package controllers

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func quick(t *testing.T) {
	moment = time.Millisecond
	t.Cleanup(func() { moment = time.Second })
}

// service imitates an API: what it answers by path, and what a change does.
type service struct {
	mu     sync.Mutex
	get    map[string]any
	change func(call string, in any) any
	calls  []string
}

func (s *service) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if out, ok := s.get[q.URL.Path]; ok && q.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	if q.Method == http.MethodGet {
		w.WriteHeader(404)
		return
	}
	var in any
	_ = json.NewDecoder(q.Body).Decode(&in)
	call := q.Method + " " + q.URL.Path
	out := s.change(call, in)
	if code, ok := out.(int); ok {
		w.WriteHeader(code)
		return
	}
	if b, _ := json.Marshal(in); out == nil {
		s.calls = append(s.calls, call+" "+string(b))
		out = map[string]any{}
	}
	_ = json.NewEncoder(w).Encode(out)
}

// offAndOn turns an interface off and on again, and looks at the calls for that.
func offAndOn(t *testing.T, x api.Controller, s *service, key string, want ...string) {
	t.Helper()
	m := New(filepath.Join(t.TempDir(), "c.json"))
	s.calls = nil
	for _, on := range []bool{false, true} {
		if err := m.Switch(t.Context(), x, needs, key, on); err != nil {
			t.Errorf("%s %v: %v", key, on, err)
		}
	}
	same(t, key, s.calls, want)
}

func reboots(t *testing.T, x api.Controller, s *service, device string, want ...string) {
	t.Helper()
	s.calls = nil
	if err := New(filepath.Join(t.TempDir(), "c.json")).Restart(t.Context(), x, needs, device); err != nil {
		t.Errorf("%s: %v", device, err)
	}
	same(t, device, s.calls, want)
}

// anyCertificate lets the request for a token go to a test server.
func anyCertificate(t *testing.T) {
	old := signIn
	signIn = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	t.Cleanup(func() { signIn = old })
}

func merge(to map[string]any, in any) {
	for k, v := range in.(map[string]any) {
		to[k] = v
	}
}

func TestSwitchUnifi(t *testing.T) {
	quick(t)
	data := func(v ...any) any { return map[string]any{"meta": map[string]any{"rc": "ok"}, "data": v} }
	device := map[string]any{"_id": "d1", "mac": "02:cc:00:00:00:01", "name": "sw", "type": "usw", "state": 1,
		"port_overrides": []any{map[string]any{"port_idx": 2, "name": "Camera", "poe_mode": "auto"}, map[string]any{"port_idx": 3, "port_security_enabled": true, "port_security_mac_address": []any{"02:bb:00:00:00:01"}}},
		"port_table":     []any{map[string]any{"port_idx": 1, "is_uplink": true, "up": true}, map[string]any{"port_idx": 2, "up": true}, map[string]any{"port_idx": 3}, map[string]any{"port_idx": 4, "portconf_id": "P"}}}
	wifi := map[string]any{"_id": "w1", "name": "Home", "enabled": true}
	const at1 = "/proxy/network/api/s/default"
	s := &service{get: map[string]any{
		"/proxy/network/api/self/sites": data(map[string]any{"name": "default"}), at1 + "/stat/sysinfo": data(), at1 + "/rest/networkconf": data(),
		at1 + "/stat/sta": data(), at1 + "/stat/device": data(device), at1 + "/rest/wlanconf": data(wifi),
	}, change: func(call string, in any) any {
		switch call {
		case "POST /api/auth/login", "POST /api/auth/logout":
			return map[string]any{}
		case "PUT " + at1 + "/rest/device/d1":
			merge(device, in)
		case "PUT " + at1 + "/rest/wlanconf/w1":
			merge(wifi, in)
		}
		return nil
	}}
	x := at(t, s, api.Controller{Type: "unifi", Username: model.Ptr("u"), Password: model.Ptr("p")})
	rest := `{"port_idx":3,"port_security_enabled":true,"port_security_mac_address":["02:bb:00:00:00:01"]}`
	offAndOn(t, x, s, "02:cc:00:00:00:01/2",
		"PUT "+at1+`/rest/device/d1 {"port_overrides":[{"name":"Camera","poe_mode":"auto","port_idx":2,"port_security_enabled":true},`+rest+`]}`,
		"PUT "+at1+`/rest/device/d1 {"port_overrides":[{"name":"Camera","poe_mode":"auto","port_idx":2,"port_security_enabled":false},`+rest+`]}`)
	offAndOn(t, x, s, "Home", "PUT "+at1+`/rest/wlanconf/w1 {"enabled":false}`, "PUT "+at1+`/rest/wlanconf/w1 {"enabled":true}`)
	reboots(t, x, s, "sw", "POST "+at1+`/cmd/devmgr {"cmd":"restart","mac":"02:cc:00:00:00:01","reboot_type":"soft"}`)
	m := New(filepath.Join(t.TempDir(), "c.json"))
	for key, why := range map[string]string{"Port 1": "leads to this firewall", "Port 3": "lose that list", "Port 9": "no interface"} {
		if err := m.Switch(t.Context(), x, needs, key, false); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", key, err)
		}
	}
	// A port without settings of its own keeps its profile. This is how the web pages turn one off.
	if err := m.Switch(t.Context(), x, needs, "Port 4", false); err != nil || !strings.Contains(s.calls[len(s.calls)-1], `"port_idx":4,"port_security_enabled":true,"portconf_id":"P"`) {
		t.Errorf("%v %q", err, s.calls)
	}
	device["port_overrides"] = []any{map[string]any{"port_idx": 2, "port_security_enabled": true, "native_networkconf_id": "", "tagged_vlan_mgmt": "block_all", "forward": "customize", "voice_networkconf_id": ""}}
	if err := m.Switch(t.Context(), x, needs, "Port 2", true); err != nil || !strings.HasSuffix(s.calls[len(s.calls)-1], `[{"port_idx":2,"port_security_enabled":false,"tagged_vlan_mgmt":"auto"}]}`) {
		t.Errorf("%v %q", err, s.calls)
	}
}

func TestSwitchOmada(t *testing.T) {
	quick(t)
	o := &omadaFake{off: map[string]bool{}, nets: []map[string]any{{"id": "N1", "name": "LAN", "primary": true, "vlan": 1.0}, {"id": "N30", "name": "iot", "vlan": 30.0}}}
	x := at(t, o, api.Controller{Type: "omada", Key: model.Ptr("AK-1")})
	m := New(filepath.Join(t.TempDir(), "c.json"))
	if err := errorsOf(m.Switch(t.Context(), x, needs, "Port2", false), m.Switch(t.Context(), x, needs, "Home", false), m.Restart(t.Context(), x, needs, "ap")); err != nil || !o.off["2"] || !o.off["X"] {
		t.Errorf("%v %v", err, o.off)
	}
	if c := o.calls[len(o.calls)-2]; c != "POST /S1/devices/AA-00-00-00-00-02/reboot" {
		t.Errorf("%q", o.calls)
	}
	if err := m.Switch(t.Context(), x, needs, "Port3", false); err == nil {
		t.Error("the port to the access point can be turned off")
	}
	if err := errorsOf(m.Switch(t.Context(), x, needs, "Port2", true), m.Switch(t.Context(), x, needs, "Home", true)); err != nil || o.off["2"] || o.off["X"] {
		t.Errorf("%v %v", err, o.off)
	}
}

func TestSwitchCloud(t *testing.T) {
	quick(t)
	t.Run("meraki", func(t *testing.T) {
		port, ssid := map[string]any{"portId": "2", "type": "access", "vlan": 1, "enabled": true}, map[string]any{"number": 0, "name": "Home", "enabled": true}
		gate := map[string]any{"number": 4, "enabled": true}
		s := &service{change: func(call string, in any) any {
			if to := map[string]map[string]any{"PUT /api/v1/devices/Q1/switch/ports/2": port, "PUT /api/v1/networks/N/wireless/ssids/0": ssid, "PUT /api/v1/networks/N/appliance/ports/4": gate}[call]; to != nil {
				merge(to, in)
			}
			return nil
		}, get: map[string]any{
			"/api/v1/organizations": []any{map[string]any{"id": "1"}}, "/api/v1/organizations/1/networks": []any{map[string]any{"id": "N"}}, "/api/v1/organizations/1/devices/availabilities": []any{},
			"/api/v1/organizations/1/devices": []any{map[string]any{"serial": "Q1", "name": "sw", "mac": "02:cc:00:00:00:01", "productType": "switch"}, map[string]any{"serial": "Q2", "name": "gw", "mac": "02:cc:00:00:00:02", "productType": "appliance"}},
			"/api/v1/devices/Q1/switch/ports": []any{port}, "/api/v1/devices/Q1/switch/ports/statuses": []any{}, "/api/v1/networks/N/wireless/ssids": []any{ssid},
			"/api/v1/networks/N/appliance/ports": []any{gate}, "/api/v1/networks/N/clients": []any{},
		}}
		x := at(t, s, api.Controller{Type: "meraki", Key: model.Ptr("k")})
		for key, path := range map[string]string{"sw 2": "/devices/Q1/switch/ports/2", "Home": "/networks/N/wireless/ssids/0", "gw Port 4": "/networks/N/appliance/ports/4"} {
			offAndOn(t, x, s, key, "PUT /api/v1"+path+` {"enabled":false}`, "PUT /api/v1"+path+` {"enabled":true}`)
		}
		reboots(t, x, s, "gw", "POST /api/v1/devices/Q2/reboot null")
		if err := New(filepath.Join(t.TempDir(), "c.json")).Restart(t.Context(), x, needs, ""); err == nil {
			t.Error("one of several devices restarts without being named")
		}
	})
	t.Run("nebula", func(t *testing.T) {
		port, wifi := map[string]any{"portNum": 2, "enabled": true, "portVid": 1}, []any{map[string]any{"wpaKey": "secret", "name": "Home", "enabled": true}, map[string]any{"wpaKey": "********", "name": "Hidden", "enabled": true}, map[string]any{"wpaKey": "", "name": "", "enabled": false}}
		s := &service{change: func(call string, in any) any {
			switch call {
			case "POST /v1/nebula/S/sw/D/port-settings":
				merge(port, in)
			case "PATCH /v1/nebula/S/ap/wlan-settings":
				merge(wifi[0].(map[string]any), in.([]any)[0])
			}
			return nil
		}, get: map[string]any{
			"/v1/nebula/organizations": []any{map[string]any{"orgId": "O"}}, "/v1/nebula/organizations/O/sites": []any{map[string]any{"siteId": "S"}},
			"/v1/nebula/organizations/O/sites/devices": []any{map[string]any{"siteId": "S", "devices": []any{map[string]any{"devId": "D", "name": "sw", "mac": "02:cc:00:00:00:01", "type": "SW"}}}},
			"/v1/nebula/S/sw/D/port-settings":          []any{port}, "/v1/nebula/S/sw/D/ports-status": []any{}, "/v1/nebula/S/sw/D/l2-mac-table": []any{}, "/v1/nebula/S/ap/wlan-settings": wifi,
		}}
		x := at(t, s, api.Controller{Type: "nebula", Key: model.Ptr("k")})
		set := func(on bool) string {
			return fmt.Sprintf(`POST /v1/nebula/S/sw/D/port-settings {"allowedVLAN":[],"enabled":%t,"portNum":2,"portVid":1,"pseEnabled":null,"trunk":false}`, on)
		}
		offAndOn(t, x, s, "Port 2", set(false), set(true))
		air := func(on bool) string {
			return fmt.Sprintf(`PATCH /v1/nebula/S/ap/wlan-settings [{"enabled":%t,"id":1,"name":"Home","wpaKey":"secret"}]`, on)
		}
		offAndOn(t, x, s, "Home", air(false), air(true))
		reboots(t, x, s, "", "POST /v1/nebula/S/livetool/D/reboot null")
		if err := New(filepath.Join(t.TempDir(), "c.json")).Switch(t.Context(), x, needs, "Hidden", false); err == nil || len(s.calls) != 1 {
			t.Errorf("a masked password went back: %v %q", err, s.calls)
		}
	})
	t.Run("aruba", func(t *testing.T) {
		const trouble = "/network-troubleshooting/v1"
		s := &service{change: func(call string, in any) any {
			if strings.Contains(call, "/cx/") {
				return 404
			}
			return nil
		}, get: map[string]any{
			"/network-monitoring/v1/devices": map[string]any{"items": []any{map[string]any{"serialNumber": "S1", "macAddress": "02:cc:00:00:00:01", "deviceName": "sw", "deviceType": "SWITCH"}, map[string]any{"serialNumber": "S2", "macAddress": "02:cc:00:00:00:02", "deviceName": "ap", "deviceType": "ACCESS_POINT"}}},
			"/network-monitoring/v1/clients": map[string]any{"items": []any{}},
		}}
		x := at(t, signed(t, "/as/token.oauth2", s.ServeHTTP), api.Controller{Type: "aruba", ClientId: model.Ptr("id"), Key: model.Ptr("secret")})
		old := arubaTokens
		arubaTokens = "https://" + x.Address + "/as/token.oauth2"
		defer func() { arubaTokens = old }()
		anyCertificate(t)
		reboots(t, x, s, "ap", "POST "+trouble+"/aps/S2/reboot {}")
		reboots(t, x, s, "sw", "POST "+trouble+"/aos-s/S1/reboot {}")
	})
	t.Run("ruckus", func(t *testing.T) {
		port := map[string]any{"id": "x", "ports": []any{"1/1/2"}, "portEnable": true, "untaggedVlan": 30, "taggedVlans": []any{"10"}, "name": nil}
		s := &service{change: func(call string, in any) any {
			switch call {
			case "POST /venues/aps/query":
				return map[string]any{"totalCount": 1, "data": []any{map[string]any{"name": "ap", "serialNumber": "A1", "venueId": "V", "macAddress": "02:cc:00:00:00:02"}}}
			case "POST /venues/aps/clients/query", "POST /venues/switches/clients/query":
				return map[string]any{"data": []any{}}
			case "PUT /venues/V/switches/02:cc:00:00:00:01/portSettings":
				merge(port, in)
			}
			return nil
		}, get: map[string]any{
			"/venues": []any{map[string]any{"id": "V"}}, "/venues/V/switches": []any{map[string]any{"id": "02:cc:00:00:00:01", "name": "sw"}}, "/venues/V/switches/02:cc:00:00:00:01/portSettings": []any{port},
		}}
		x := at(t, signed(t, "/oauth2/token/T", s.ServeHTTP), api.Controller{Type: "ruckus", ClientId: model.Ptr("id"), Key: model.Ptr("secret"), Site: model.Ptr("T")})
		anyCertificate(t)
		set := func(on bool) string {
			return fmt.Sprintf(`PUT /venues/V/switches/02:cc:00:00:00:01/portSettings {"portEnable":%t,"ports":["1/1/2"],"taggedVlans":["10"],"untaggedVlan":30}`, on)
		}
		offAndOn(t, x, s, "sw 1/1/2", set(false), set(true))
		reboots(t, x, s, "ap", `PATCH /venues/V/aps/A1/systemCommands {"type":"REBOOT"}`)
		reboots(t, x, s, "sw", `POST /venues/V/switches/02:cc:00:00:00:01/deviceRequests {"deviceRequestAction":"reboot","switchIdList":["02:cc:00:00:00:01"]}`)
	})
}

func TestSwitchOpenwrt(t *testing.T) {
	quick(t)
	o := newWrt()
	o.files["network"] = append(o.files["network"], section{".name": "wwan", ".type": "interface", "proto": "qmi", "device": "/dev/cdc-wdm0", "auto": "0"})
	o.files["wireless"] = []section{{".name": "radio0", ".type": "wifi-device", "disabled": "1"}, {".name": "home", ".type": "wifi-iface", "device": "radio0", "mode": "ap", "ssid": "Home", "network": "lan"}, {".name": "guest", ".type": "wifi-iface", "device": "radio0", "mode": "ap", "ssid": "Guest", "network": "lan"}}
	x := at(t, o, api.Controller{Type: "openwrt", Username: model.Ptr("root"), Password: model.Ptr("lab")})
	m := New(filepath.Join(t.TempDir(), "c.json"))
	turn := func(key string, on bool) {
		t.Helper()
		if err := m.Switch(t.Context(), x, needs, key, on); err != nil {
			t.Errorf("%s %v: %v", key, on, err)
		}
	}
	part := func(file, name string) section {
		for _, s := range o.files[file] {
			if s.name() == name || s.text("name") == name {
				return s
			}
		}
		return nil
	}
	turn("wwan", false)
	if part("network", "wwan")["disabled"] != "1" || o.waiting || o.changed {
		t.Errorf("%v", part("network", "wwan"))
	}
	turn("wwan", true)
	if part("network", "wwan")["disabled"] != "0" || !slices.Equal(o.started, []string{"wwan"}) {
		t.Errorf("%v %v", part("network", "wwan"), o.started)
	}
	if err := m.Switch(t.Context(), x, needs, "lan", false); err == nil || !strings.Contains(err.Error(), "reaches the device there") {
		t.Errorf("the interface with the address can be turned off: %v", err)
	}
	if err := m.Switch(t.Context(), x, needs, "lan1", false); err == nil {
		t.Error("the port to the firewall can be turned off")
	}
	turn("lan2", false)
	if part("network", "lan2")["enabled"] != "0" {
		t.Errorf("%v", o.files["network"])
	}
	turn("lan2", true)
	// The radio comes on for one network, and not for the other.
	turn("Home", true)
	if part("wireless", "radio0")["disabled"] != "0" || part("wireless", "guest")["disabled"] != "1" || part("wireless", "home")["disabled"] != "0" {
		t.Errorf("%v", o.files["wireless"])
	}
	if err := m.Restart(t.Context(), x, needs, ""); err != nil || o.reboots != 1 {
		t.Errorf("%v, %d reboots", err, o.reboots)
	}
}

// wait looks until something is so.
func wait(t *testing.T, what string, so func() bool) {
	t.Helper()
	for range 500 {
		if so() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not so: %s", what)
}

func TestAct(t *testing.T) {
	quick(t)
	r := newRouter()
	r.lists["/interface"] = []row{{".id": "*1", "name": "ether1", "type": "ether"}, {".id": "*2", "name": "ether2", "type": "ether", "running": "true"}, {".id": "*3", "name": "ether3", "type": "ether"},
		{".id": "*4", "name": "bridge", "type": "bridge"}, {".id": "*5", "name": "lte1", "type": "lte", "running": "true"}, {".id": "*6", "name": "mgmt", "type": "vlan"}}
	r.lists["/ip/address"] = []row{{"address": "127.0.0.1/24", "interface": "mgmt"}}
	r.lists["/interface/vlan"] = []row{{"name": "mgmt", "interface": "bridge"}}
	x := at(t, r, api.Controller{Type: "mikrotik", Username: model.Ptr("fw"), Password: model.Ptr("secret")})
	path := filepath.Join(t.TempDir(), "c.json")
	c := model.Config{Controllers: &[]api.Controller{x}}
	var running atomic.Pointer[model.Config]
	running.Store(&c)
	start := func() *Manager {
		m := New(path)
		m.Running = func() (model.Config, bool) { return *running.Load(), true }
		m.Want = func(model.Config, api.Controller) Want { return needs }
		m.ctx, m.tryAgain = t.Context(), 10*time.Millisecond
		m.mu.Lock()
		for n := range m.orders.Waiting {
			m.work(n)
		}
		m.mu.Unlock()
		return m
	}
	act := func(m *Manager, kind api.ActionType, what string) {
		a := api.Action{Type: kind, Controller: model.Ptr("c"), DeviceInterface: &what}
		if kind == api.ActionTypeDeviceReboot {
			a.DeviceInterface, a.Device = nil, &what
		}
		m.Act("watchdog line", a)
	}
	set := func(f func()) { r.mu.Lock(); defer r.mu.Unlock(); f() }
	off := func(i int) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.lists["/interface"][i].on("disabled") }
	idle := func(m *Manager) func() bool {
		return func() bool { m.mu.Lock(); defer m.mu.Unlock(); return len(m.busy) == 0 }
	}

	m := start()
	act(m, api.ActionTypeDeviceInterfaceOff, "lte1")
	wait(t, "lte1 is off", func() bool { return off(4) && idle(m)() })
	m.round(t.Context())
	s := m.Status(c)[0]
	i := slices.IndexFunc(s.Interfaces, func(i api.ControllerInterface) bool { return i.Id == "lte1" })
	if y := s.Interfaces[i]; y.Kind != "mobile" || y.Enabled || model.Str(y.SwitchedBy) != "watchdog line" || y.Waiting != nil || !s.Equipment[0].CanReboot {
		t.Errorf("%+v", y)
	}
	for _, name := range []string{"ether1", "bridge", "mgmt"} {
		if i := slices.IndexFunc(s.Interfaces, func(i api.ControllerInterface) bool { return i.Name == name }); i < 0 || s.Interfaces[i].Locked == nil {
			t.Errorf("%s can be turned off: %+v", name, s.Interfaces)
		}
	}
	// It is still known after a restart, and waits for a device that is away.
	set(func() { r.down = true })
	m = start()
	if !m.SwitchedBy("watchdog", "line") || m.SwitchedBy("watchdog", "other") {
		t.Error("forgot who turned it off")
	}
	act(m, api.ActionTypeDeviceInterfaceOn, "LTE1")
	act(m, api.ActionTypeDeviceReboot, "")
	act(m, api.ActionTypeDeviceReboot, "")
	time.Sleep(50 * time.Millisecond)
	if !off(4) || r.reboots != 0 {
		t.Error("it worked without an answer")
	}
	set(func() { r.down = false })
	wait(t, "lte1 is on", func() bool { return !off(4) && idle(m)() })
	if r.reboots != 1 {
		t.Errorf("%d reboots", r.reboots)
	}
	if m.SwitchedBy("watchdog", "line") {
		t.Error("it is back, but still counts as switched")
	}
	// What waits survives a restart and a new name.
	set(func() { r.down = true })
	act(m, api.ActionTypeDeviceInterfaceOff, "lte1")
	m.Renamed([]model.Renamed{{Collection: "controllers", From: "c", To: "d"}})
	if l := New(path).orders.Waiting; len(l["d"]) != 1 || len(l["c"]) != 0 {
		t.Errorf("%+v", l)
	}
	time.Sleep(30 * time.Millisecond) // the new name is not in force yet
	y := x
	y.Name = "d"
	running.Store(&model.Config{Controllers: &[]api.Controller{y}})
	x = y
	set(func() { r.down = false })
	wait(t, "lte1 is off again", func() bool { return off(4) && idle(m)() })
	// What can't be is given up at once.
	m.Act("schedule night", api.Action{Type: api.ActionTypeDeviceInterfaceOff, Controller: model.Ptr("d"), DeviceInterface: model.Ptr("mgmt")})
	wait(t, "it gives up", idle(m))
	if off(5) {
		t.Error("the way to the device is off")
	}
	// A person takes over.
	m.Act("schedule night", api.Action{Type: api.ActionTypeDeviceInterfaceOff, Controller: model.Ptr("d"), DeviceInterface: model.Ptr("ether3")})
	wait(t, "ether3 is off", func() bool { return off(2) && idle(m)() })
	if err := m.Switch(t.Context(), x, needs, "ether3", true); err != nil || m.SwitchedBy("schedule", "night") {
		t.Errorf("%v", err)
	}
}
