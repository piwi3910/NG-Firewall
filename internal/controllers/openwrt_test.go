package controllers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// wrtFake imitates ubus of OpenWrt, with its configuration in memory.
type wrtFake struct {
	mu    sync.Mutex
	files map[string][]section
	next  int
	// state says what waits for apply and then for confirm.
	changed, waiting bool
	lldpd, denies    bool
	reboots          int
	started          []string
}

const wrtMacs = "port no\tmac addr\t\tis local?\tageing timer\n  1\t02:00:00:00:00:01\tno\t\t   0.10\n  1\t02:aa:00:00:00:10\tyes\t\t   0.00\n  3\t02:bb:00:00:00:01\tno\t\t   4.00\n  4\t02:bb:00:00:00:02\tno\t\t   4.00\n"

func newWrt() *wrtFake {
	list := func(s ...string) []any {
		var out []any
		for _, x := range s {
			out = append(out, x)
		}
		return out
	}
	return &wrtFake{files: map[string][]section{
		"network": {
			{".name": "dev", ".type": "device", "name": "br-lan", "type": "bridge", "ports": list("lan1", "lan2", "lan3")},
			{".name": "v1", ".type": "bridge-vlan", "device": "br-lan", "vlan": "1", "ports": list("lan1:u*", "lan2:u*", "lan3:u*")},
			{".name": "lan", ".type": "interface", "device": "br-lan.1", "proto": "static", "ipaddr": "192.0.2.6/24"},
		},
		"wireless": {{".name": "radio0", ".type": "wifi-device"}, {".name": "home", ".type": "wifi-iface", "mode": "ap", "ssid": "Home", "network": "lan"}},
		"dhcp":     {{".name": "lan", ".type": "dhcp", "interface": "lan", "dhcpv4": "server"}},
		"system":   {{".name": "sys", ".type": "system", "zonename": "UTC", "timezone": "GMT0"}, {".name": "ntp", ".type": "timeserver", "enabled": "1", "server": list("0.openwrt.pool.ntp.org")}},
	}}
}

func (o *wrtFake) call(object, method string, in map[string]any) (code int, out any) {
	text := func(k string) string { s, _ := in[k].(string); return s }
	find := func() section {
		for _, s := range o.files[text("config")] {
			if s.name() == text("section") {
				return s
			}
		}
		return nil
	}
	values, _ := in["values"].(map[string]any)
	switch object + " " + method {
	case "system board":
		return 0, map[string]any{"hostname": "ap1", "model": "Example AP", "release": map[string]any{"version": "24.10.4"}}
	case "network.device status":
		return 0, map[string]any{"br-lan": map[string]any{"macaddr": "02:AA:00:00:00:10"}, "lan1": map[string]any{"carrier": true}, "lan2": map[string]any{"carrier": true}}
	case "network.wireless status":
		return 0, map[string]any{"radio0": map[string]any{"interfaces": []any{map[string]any{"section": "home", "ifname": "phy0-ap0"}}}}
	case "luci-rpc getHostHints":
		return 0, map[string]any{"02:BB:00:00:00:01": map[string]any{"name": "phone", "ipaddrs": []string{"192.0.2.50"}}}
	case "file exec":
		if p, _ := in["params"].([]any); p[0] == "showstp" {
			return 0, map[string]any{"code": 0, "stdout": "br-lan\n bridge id\t\t8000.02aa00000010\n\nlan1 (1)\n port id\t\t8001\n\nlan2 (4)\n port id\t\t8004\n\nphy0-ap0 (3)\n"}
		}
		return 0, map[string]any{"code": 0, "stdout": wrtMacs}
	case "network.interface dump":
		var all []any
		for _, s := range o.files["network"] {
			if s.kind() == "interface" && !s.on("disabled") {
				x := map[string]any{"interface": s.name(), "up": !s.off("auto") || slices.Contains(o.started, s.name())}
				if s.name() == "lan" {
					x["ipv4-address"] = []any{map[string]any{"address": "127.0.0.1", "mask": 24}}
				}
				all = append(all, x)
			}
		}
		return 0, map[string]any{"interface": all}
	case "network.interface up":
		o.started = append(o.started, text("interface"))
		return 0, nil
	case "system reboot":
		if o.denies {
			return 6, nil
		}
		o.reboots++
		return 0, nil
	case "rc list":
		return 0, map[string]any{"lldpd": map[string]any{"enabled": o.lldpd, "running": o.lldpd}}
	case "rc init":
		o.lldpd = true
		return 0, nil
	case "uci get":
		all := map[string]section{}
		if o.files[text("config")] == nil {
			return 4, nil
		}
		for i, s := range o.files[text("config")] {
			s[".index"] = float64(i)
			all[s.name()] = s
		}
		return 0, map[string]any{"values": all}
	case "session access":
		return 0, map[string]any{"access": !o.denies}
	case "uci delete":
		delete(find(), text("option"))
		o.changed = true
	case "uci set":
		s := find()
		if s == nil {
			return 4, nil
		}
		for k, v := range values {
			if l, ok := v.([]any); ok && len(l) == 0 {
				return 2, nil
			}
			s[k] = v
		}
		o.changed = true
	case "uci add":
		o.next++
		s := section{".name": fmt.Sprintf("cfg%d", o.next), ".type": text("type")}
		if n := text("name"); n != "" {
			s[".name"] = n
		}
		for k, v := range values {
			s[k] = v
		}
		o.files[text("config")] = append(o.files[text("config")], s)
		o.changed = true
		return 0, map[string]any{"section": s.name()}
	case "uci apply":
		if !o.changed || in["rollback"] != true {
			return 5, nil
		}
		o.changed, o.waiting = false, true
	case "uci confirm":
		if !o.waiting {
			return 5, nil
		}
		o.waiting = false
	case "uci revert":
	default:
		return 3, nil
	}
	return 0, nil
}

func (o *wrtFake) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var in struct {
		Params []json.RawMessage `json:"params"`
	}
	if json.NewDecoder(q.Body).Decode(&in) != nil || len(in.Params) != 4 {
		w.WriteHeader(400)
		return
	}
	var session, object, method string
	var args map[string]any
	for i, to := range []any{&session, &object, &method, &args} {
		_ = json.Unmarshal(in.Params[i], to)
	}
	var code int
	var out any
	switch {
	case method == "login" && (args["username"] != "root" || args["password"] != "lab"):
		code = 6
	case method == "login":
		out = map[string]any{"ubus_rpc_session": "s1"}
	case session != "s1":
		_, _ = fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32002,"message":"Access denied"}}`)
		return
	default:
		code, out = o.call(object, method, args)
	}
	result := []any{code}
	if out != nil {
		result = append(result, out)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
}

// TestOpenwrt runs against the imitation above, or with OPENWRT_TEST=address:port
// against a real one that is made for tests and set up like it.
func TestOpenwrt(t *testing.T) {
	o := newWrt()
	x := api.Controller{Type: "openwrt", Username: model.Ptr("root"), Password: model.Ptr("lab")}
	if real := os.Getenv("OPENWRT_TEST"); real != "" {
		x.Name, x.Address = "c", real
		print, _, err := Certificate(t.Context(), x)
		if err != nil {
			t.Fatal(err)
		}
		x.Certificate = &print
	} else {
		x, moment = at(t, o, x), time.Millisecond
	}
	before, after := fixAll(t, x)
	// The real one has no lldpd in its image.
	drop := func(s []string) []string { return slices.DeleteFunc(s, func(x string) bool { return x == "lldp" }) }
	same(t, "found", drop(before), []string{"dhcp-lan", "dns", "time", "timezone", "vlan-30"})
	same(t, "left", drop(after), nil)

	m := New(filepath.Join(t.TempDir(), "blocked"))
	const phone = "02:bb:00:00:00:01"
	facts := func() (f Facts) {
		if err := m.With(t.Context(), x, needs, func(_ context.Context, _ Link, g Facts) error { f = g; return nil }); err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := facts()
	if f.network(30) == nil || f.network(30).Name != "iot" || len(f.Clients) != 3 || len(f.Equipment[0].Ports) != 3 {
		t.Fatalf("%+v", f)
	}
	e := f.Equipment[0]
	if !e.Ports[0].Uplink || e.Ports[1].Uplink || e.Ports[1].VLAN != 0 {
		t.Errorf("%+v", e.Ports)
	}
	if c := f.Clients[1]; c.MAC != phone || c.Wifi != "Home" && os.Getenv("OPENWRT_TEST") == "" {
		t.Errorf("%+v", c)
	}
	if err := m.SetPort(t.Context(), x, needs, e.MAC, "lan1", 30); err == nil {
		t.Error("the port to the firewall can be moved")
	}
	err := errorsOf(m.SetPort(t.Context(), x, needs, e.MAC, "lan2", 30), m.SetWifi(t.Context(), x, needs, f.Wifi[0].ID, 30),
		m.With(t.Context(), x, needs, func(ctx context.Context, l Link, _ Facts) error { return l.Block(ctx, phone, true) }))
	if err != nil {
		t.Fatal(err)
	}
	f = facts()
	if f.Equipment[0].Ports[1].VLAN != 30 || f.Equipment[0].Ports[2].VLAN != 0 || f.Wifi[0].VLAN != 30 || !f.Clients[1].Blocked || f.Clients[2].Blocked {
		t.Errorf("after the changes: %+v", f)
	}
	err = errorsOf(m.SetPort(t.Context(), x, needs, e.MAC, "lan2", 0), m.With(t.Context(), x, needs, func(ctx context.Context, l Link, _ Facts) error { return l.Block(ctx, phone, false) }))
	if f = facts(); err != nil || f.Equipment[0].Ports[1].VLAN != 0 || f.Clients[1].Blocked {
		t.Errorf("not undone: %v %+v", err, f)
	}
	if o.changed || o.waiting {
		t.Error("a change was not applied and confirmed")
	}
	if o.denies = true; os.Getenv("OPENWRT_TEST") == "" {
		if _, err := Open(t.Context(), x); err == nil || !strings.Contains(err.Error(), "kuvryn-guard.json") {
			t.Errorf("without the rights: %v", err)
		}
	}
	x.Password = model.Ptr("wrong")
	if _, err := Open(t.Context(), x); err == nil || !strings.Contains(err.Error(), "refused the user name") {
		t.Errorf("a wrong password: %v", err)
	}
}

func TestPosixZone(t *testing.T) {
	if _, err := os.Stat("/usr/share/zoneinfo/Asia/Dubai"); err != nil {
		t.Skip("no time zones here")
	}
	if z := posixZone("Asia/Dubai"); z != "<+04>-4" {
		t.Errorf("%q", z)
	}
	if posixZone("../../etc/passwd") != "" {
		t.Error("it reads another file")
	}
}
