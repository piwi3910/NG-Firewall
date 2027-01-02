package controllers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const fwMAC = "02:00:00:00:00:01"

var needs = Want{
	DNS: "192.0.2.1", Time: "192.0.2.1", Timezone: "Asia/Dubai", MACs: []string{fwMAC},
	Networks: []Wanted{{Name: "lan", Address: netip.MustParsePrefix("192.0.2.1/24"), DHCP: true}, {Name: "iot", VLAN: 30, Address: netip.MustParsePrefix("198.51.100.1/24"), DHCP: true}},
}

// at makes the entry for a test server, with its certificate accepted.
func at(t *testing.T, h http.Handler, x api.Controller) api.Controller {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	x.Name, x.Address = "c", strings.TrimPrefix(s.URL, "https://")
	x.Certificate = model.Ptr(fingerprint(s.Certificate()))
	return x
}

func ids(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	slices.Sort(out)
	return out
}

// fixAll applies every change, and returns what is left after that.
func fixAll(t *testing.T, x api.Controller) (before, after []string) {
	t.Helper()
	m := New(filepath.Join(t.TempDir(), "blocked"))
	scan := func() (all, can []string) {
		err := m.With(t.Context(), x, needs, func(ctx context.Context, l Link, f Facts) error {
			fs, err := l.Check(ctx, f, needs)
			for _, y := range fs {
				if y.Fix != nil {
					can = append(can, y.ID)
				}
			}
			all = ids(fs)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return all, can
	}
	before, can := scan()
	rs, err := m.Change(t.Context(), x, needs, can)
	if err != nil || len(rs) != len(can) {
		t.Fatalf("%v %+v, wanted %v", err, rs, can)
	}
	for _, r := range rs {
		if r.Err != nil {
			t.Errorf("%s: %v", r.ID, r.Err)
		}
	}
	after, _ = scan()
	return before, after
}

func same(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, wanted %q", what, got, want)
	}
}

func TestCertificate(t *testing.T) {
	asked := 0
	x := at(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked++ }), api.Controller{Type: "mikrotik", Username: model.Ptr("u"), Password: model.Ptr("p")})
	good := *x.Certificate
	x.Certificate = nil
	print, trusted, err := Certificate(t.Context(), x)
	if err != nil || trusted || print != good {
		t.Errorf("%q %v %v", print, trusted, err)
	}
	for _, c := range []*string{nil, model.Ptr(strings.Repeat("0", 64))} {
		x.Certificate = c
		if _, err := Open(t.Context(), x); err != ErrCertificate {
			t.Errorf("another certificate: %v", err)
		}
	}
	if asked != 0 {
		t.Error("a request with the password went to a controller that is not trusted")
	}
	x.Certificate = &good
	if _, trusted, _ := Certificate(t.Context(), x); !trusted {
		t.Error("the accepted certificate is refused")
	}
}

// router imitates the REST API of RouterOS.
type router struct {
	mu    sync.Mutex
	one   map[string]row
	lists map[string][]row
	next  int

	reboots int
	down    bool // it does not answer
}

func (r *router) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.down {
		w.WriteHeader(503)
		return
	}
	if u, p, _ := q.BasicAuth(); u != "fw" || p != "secret" {
		w.WriteHeader(401)
		return
	}
	menu := strings.TrimPrefix(q.URL.Path, "/rest")
	var in row
	if q.Body != nil {
		_ = json.NewDecoder(q.Body).Decode(&in)
	}
	fail := func(code int) {
		w.WriteHeader(code)
		_, _ = fmt.Fprintf(w, `{"error":%d,"message":"no such command"}`, code)
	}
	answer := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch q.Method {
	case http.MethodGet:
		if o, ok := r.one[menu]; ok {
			answer(o)
		} else if l, ok := r.lists[menu]; ok {
			answer(l)
		} else {
			fail(400)
		}
	case http.MethodPost:
		if menu == "/system/reboot" {
			r.reboots++
			answer([]row{})
			return
		}
		o, ok := r.one[strings.TrimSuffix(menu, "/set")]
		if !ok {
			fail(400)
			return
		}
		for k, v := range in {
			o[k] = v
		}
		answer([]row{})
	case http.MethodPut:
		if _, ok := r.lists[menu]; !ok {
			fail(400)
			return
		}
		r.next++
		in[".id"] = fmt.Sprintf("*F%d", r.next)
		r.lists[menu] = append(r.lists[menu], in)
		w.WriteHeader(201)
		answer(in)
	case http.MethodPatch, http.MethodDelete:
		i := strings.LastIndex(menu, "/")
		l := r.lists[menu[:i]]
		at := slices.IndexFunc(l, func(x row) bool { return x[".id"] == menu[i+1:] })
		if at < 0 || strings.Contains(q.URL.EscapedPath(), "%2A") {
			fail(404)
			return
		}
		if q.Method == http.MethodDelete {
			r.lists[menu[:i]] = slices.Delete(l, at, at+1)
			w.WriteHeader(204)
			return
		}
		for k, v := range in {
			l[at][k] = v
		}
		answer(l[at])
	}
}

func newRouter() *router {
	return &router{
		one: map[string]row{
			"/system/resource": {"version": "7.22 (stable)", "board-name": "CRS326"}, "/system/identity": {"name": "sw1"},
			"/ip/neighbor/discovery-settings": {"protocol": "cdp,mndp", "discover-interface-list": "none", "mode": "tx-and-rx"},
			"/ip/dns":                         {"servers": "8.8.8.8", "dynamic-servers": ""}, "/system/ntp/client": {"enabled": "false", "servers": ""}, "/system/clock": {"time-zone-name": "UTC"},
		},
		lists: map[string][]row{
			"/interface/bridge":        {{".id": "*1", "name": "bridge", "mac-address": "02:AA:00:00:00:01", "vlan-filtering": "false", "dhcp-snooping": "false"}},
			"/interface/bridge/port":   {{".id": "*1", "interface": "ether1", "bridge": "bridge", "pvid": "1"}, {".id": "*2", "interface": "ether2", "bridge": "bridge", "pvid": "1"}, {".id": "*3", "interface": "ether3", "bridge": "bridge", "pvid": "1"}},
			"/interface/bridge/vlan":   {{".id": "*1", "bridge": "bridge", "vlan-ids": "10", "tagged": "ether1,ether3", "untagged": "ether2", "comment": "office"}},
			"/interface/bridge/host":   {{"mac-address": "02:00:00:00:00:01", "on-interface": "ether1", "bridge": "bridge"}, {"mac-address": "02:BB:00:00:00:01", "on-interface": "ether2", "bridge": "bridge"}, {"mac-address": "02:AA:00:00:00:01", "on-interface": "bridge", "bridge": "bridge", "local": "true"}},
			"/interface/bridge/filter": {},
			"/interface/ethernet":      {{"name": "ether1", "running": "true"}, {"name": "ether2", "running": "true"}, {"name": "ether3", "running": "false"}},
			"/ip/dhcp-server":          {{".id": "*1", "name": "defconf", "interface": "bridge", "disabled": "false"}},
			"/ip/firewall/nat":         {{".id": "*1", "action": "masquerade", "chain": "srcnat"}, {".id": "*2", "action": "dst-nat"}},
			"/ip/arp":                  {{"mac-address": "02:BB:00:00:00:01", "address": "192.0.2.50"}},
		},
	}
}

func TestMikrotik(t *testing.T) {
	r := newRouter()
	x := at(t, r, api.Controller{Type: "mikrotik", Username: model.Ptr("fw"), Password: model.Ptr("secret")})
	before, after := fixAll(t, x)
	same(t, "found", before, []string{"dhcp-defconf", "dhcp-guard-bridge", "dns", "lldp", "lldp-ports", "nat-1", "time", "timezone", "vlan-30", "vlan-filtering-bridge"})
	same(t, "left", after, []string{"vlan-filtering-bridge"})
	if v := r.lists["/interface/bridge/vlan"][1]; v["tagged"] != "ether1,ether3" || v["vlan-ids"] != "30" {
		t.Errorf("the new VLAN: %v", v)
	}
	if r.lists["/interface/bridge/port"][0]["trusted"] != "yes" || r.one["/ip/neighbor/discovery-settings"]["protocol"] != "cdp,mndp,lldp" {
		t.Error("the port to the firewall is not trusted, or other protocols went away")
	}

	m := New(filepath.Join(t.TempDir(), "blocked"))
	if err := m.SetPort(t.Context(), x, needs, "02:aa:00:00:00:01", "ether1", 30); err == nil {
		t.Error("the port to the firewall can be moved")
	}
	if err := m.SetPort(t.Context(), x, needs, "02:aa:00:00:00:01", "ether2", 99); err == nil {
		t.Error("a port can go into a VLAN that does not exist")
	}
	if err := m.SetPort(t.Context(), x, needs, "02:aa:00:00:00:01", "ether2", 30); err != nil {
		t.Fatal(err)
	}
	if p, v := r.lists["/interface/bridge/port"][1], r.lists["/interface/bridge/vlan"][0]; p["pvid"] != "30" || v["untagged"] != "" {
		t.Errorf("after moving the port: %v %v", p, v)
	}
	bad := x
	bad.Password = model.Ptr("wrong")
	if _, err := Open(t.Context(), bad); err == nil || !strings.Contains(err.Error(), "refused the user name") {
		t.Errorf("a wrong password: %v", err)
	}
}

func TestFollow(t *testing.T) {
	r := newRouter()
	r.lists["/ip/neighbor"] = []row{{"interface": "ether3,bridge", "mac-address": "02:AA:00:00:00:07", "identity": "closet", "interface-name": "g1", "system-caps-enabled": "bridge,router", "board": "CSS"}}
	x := at(t, r, api.Controller{Type: "mikrotik", Username: model.Ptr("fw"), Password: model.Ptr("secret")})
	path := filepath.Join(t.TempDir(), "blocked")
	c := model.Config{Controllers: &[]api.Controller{x}, Interfaces: []api.Interface{{Name: "iot", Type: api.InterfaceTypeVlan, VlanId: model.Ptr(30), Controllers: &[]string{"c"}}, {Name: "other", Type: api.InterfaceTypeVlan, VlanId: model.Ptr(40)}}}
	confirmed, bad := false, []string{"02:bb:00:00:00:01", fwMAC}
	start := func() *Manager {
		m := New(path)
		m.Running = func() (model.Config, bool) { return c, confirmed }
		m.Want = func(model.Config, api.Controller) Want { return needs }
		m.Quarantined = func() []string { return bad }
		return m
	}
	m := start()
	m.round(t.Context())
	if len(r.lists["/interface/bridge/vlan"]) != 1 || len(r.lists["/interface/bridge/filter"]) != 0 {
		t.Fatal("something was written before the commit was confirmed")
	}
	if n := m.All()[0].Neighbours; len(n) != 1 || n[0] != (Neighbour{Equipment: "02:aa:00:00:00:01", Port: "ether3", MAC: "02:aa:00:00:00:07", Name: "closet", FarPort: "g1", Model: "CSS", Kind: "switch"}) {
		t.Errorf("%+v", n)
	}
	s := m.Status(c)[0]
	if s.State != "connected" || s.Devices != 2 || model.Str(s.Version) != "7.22" || len(s.Equipment) != 1 || !model.Bool(s.Equipment[0].Ports[0].Uplink) || model.Bool(s.Equipment[0].Ports[1].Uplink) {
		t.Errorf("%+v", s)
	}
	if p := m.Places()["02:bb:00:00:00:01"]; p.Port != "ether2" || p.Equipment != "sw1" || p.Address != "192.0.2.50" {
		t.Errorf("%+v", p)
	}
	confirmed = true
	m = start()
	m.round(t.Context())
	if v := r.lists["/interface/bridge/vlan"]; len(v) != 2 || v[1]["vlan-ids"] != "30" {
		t.Errorf("the VLANs: %v", v)
	}
	if f := r.lists["/interface/bridge/filter"]; len(f) != 2 || !strings.HasPrefix(f[0]["src-mac-address"], "02:bb:00:00:00:01/") {
		t.Errorf("only the device in quarantine is to be blocked: %v", f)
	}
	// It also knows after a restart what it has to let go.
	bad = nil
	m = start()
	m.round(t.Context())
	if f := r.lists["/interface/bridge/filter"]; len(f) != 0 {
		t.Errorf("still blocked: %v", f)
	}
}

// omadaFake imitates what is used of the Open API, as its program describes it.
type omadaFake struct {
	mu    sync.Mutex
	site  map[string]any
	lldp  bool
	nets  []map[string]any
	calls []string
	off   map[string]bool // ports and Wi-Fi networks
}

func (o *omadaFake) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	reply := func(code int, v any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"errorCode": code, "msg": "m", "result": v})
	}
	page := func(l any, n int) { reply(0, map[string]any{"totalRows": n, "data": l}) }
	var in map[string]any
	_ = json.NewDecoder(q.Body).Decode(&in)
	if q.URL.Path == "/api/info" {
		reply(0, map[string]any{"omadacId": "OID", "controllerVer": "6.4"})
		return
	}
	if q.URL.Path == "/openapi/authorize/token" {
		if in["client_secret"] != "s" || in["omadacId"] != "OID" {
			reply(-44106, nil)
			return
		}
		reply(0, map[string]any{"accessToken": "T"})
		return
	}
	if a := q.Header.Get("Authorization"); a != "Bearer AK-1" && a != "AccessToken=T" {
		w.WriteHeader(401)
		return
	}
	path := strings.TrimPrefix(q.URL.Path, "/openapi/v1/OID/sites")
	if q.Method != http.MethodGet {
		o.calls = append(o.calls, q.Method+" "+path)
	}
	switch rest := strings.TrimPrefix(path, "/S1"); {
	case path == "":
		page([]any{map[string]any{"siteId": "S1", "name": "Home"}}, 1)
	case rest == "" && q.Method == http.MethodPut:
		for k, v := range in {
			o.site[k] = v
		}
		reply(0, nil)
	case rest == "":
		reply(0, o.site)
	case rest == "/lldp" && q.Method == http.MethodPatch:
		o.lldp = in["lldp"].(map[string]any)["enable"].(bool)
		reply(0, nil)
	case rest == "/lldp":
		reply(0, map[string]any{"lldp": map[string]any{"enable": o.lldp}})
	case rest == "/lan-networks" && q.Method == http.MethodPost:
		in["id"] = "N30"
		o.nets = append(o.nets, in)
		reply(0, nil)
	case rest == "/lan-networks":
		page(o.nets, len(o.nets))
	case strings.HasPrefix(rest, "/lan-networks/"):
		for i, n := range o.nets {
			if n["id"] == strings.TrimPrefix(rest, "/lan-networks/") {
				if in["primary"] != nil {
					reply(-1, nil)
					return
				}
				in["id"], in["primary"] = n["id"], n["primary"]
				o.nets[i] = in
			}
		}
		reply(0, nil)
	case rest == "/devices":
		page([]any{
			map[string]any{"mac": "AA-00-00-00-00-01", "name": "sw", "type": "switch", "status": 1, "ip": "192.0.2.5"},
			map[string]any{"mac": "AA-00-00-00-00-02", "name": "ap", "type": "ap", "status": 1, "uplinkDeviceMac": "AA-00-00-00-00-01", "uplinkDevicePort": "3"},
		}, 2)
	case rest == "/clients":
		page([]any{map[string]any{"mac": "AA-00-00-00-00-09", "hostName": "phone", "wireless": true, "ssid": "Home", "apMac": "AA-00-00-00-00-02"}, map[string]any{"mac": "AA-00-00-00-00-08", "switchMac": "AA-00-00-00-00-01", "port": 4}}, 2)
	case rest == "/switches/AA-00-00-00-00-01":
		ports := []any{}
		for n := 1; n <= 4; n++ {
			ports = append(ports, map[string]any{"port": n, "name": fmt.Sprintf("Port%d", n), "status": map[bool]int{true: 0, false: 1}[o.off[fmt.Sprint(n)]], "profileId": map[bool]string{true: "P0", false: "P30"}[n == 4], "portStatus": map[string]any{"linkStatus": 1}})
		}
		reply(0, map[string]any{"portList": ports})
	case strings.HasSuffix(rest, "/status") && q.Method == http.MethodPut:
		o.off[strings.Split(rest, "/")[4]] = in["status"] == 0.0
		reply(0, nil)
	case rest == "/wireless-network/ssids/X/enable":
		o.off["X"] = in["ssidEnable"] == false
		reply(0, nil)
	case rest == "/lan-profiles":
		page([]any{map[string]any{"id": "P0", "flag": 2, "nativeNetworkId": "N30"}, map[string]any{"id": "P30", "flag": 1, "nativeNetworkId": "N30"}}, 2)
	case rest == "/wireless-network/wlans":
		reply(0, []any{map[string]any{"wlanId": "W", "name": "Default"}})
	case rest == "/wireless-network/wlans/W/ssids":
		page([]any{map[string]any{"ssidId": "X", "name": "Home", "ssidEnable": !o.off["X"]}}, 1)
	case rest == "/wireless-network/wlans/W/ssids/X":
		reply(0, map[string]any{"name": "Home", "band": 3, "security": 3, "pskSetting": map[string]any{"securityKey": "k"}})
	default:
		o.calls = append(o.calls, fmt.Sprint(in))
		reply(0, nil)
	}
}

func TestOmada(t *testing.T) {
	o := &omadaFake{site: map[string]any{"name": "Home", "region": "United Arab Emirates", "timeZone": "UTC", "scenario": "Home", "ntpEnable": false}, nets: []map[string]any{{"id": "N1", "name": "LAN", "primary": true, "vlan": 1.0, "purpose": 1.0}}}
	x := at(t, o, api.Controller{Type: "omada", Key: model.Ptr("AK-1")})
	before, after := fixAll(t, x)
	same(t, "found", before, []string{"dhcp-guard-0", "lldp", "time", "timezone", "vlan-30"})
	same(t, "left", after, []string{"timezone"})
	if o.site["region"] != "United Arab Emirates" || o.nets[0]["name"] != "LAN" {
		t.Errorf("other settings changed: %v %v", o.site, o.nets[0])
	}
	x.ClientId, x.Key = model.Ptr("id"), model.Ptr("s")
	m := New(filepath.Join(t.TempDir(), "blocked"))
	o.calls = nil
	if err := m.SetPort(t.Context(), x, needs, "aa:00:00:00:00:01", "3", 30); err == nil {
		t.Error("the port to the access point can be moved")
	}
	err := m.With(t.Context(), x, needs, func(ctx context.Context, l Link, f Facts) error {
		if len(f.Clients) != 2 || f.Clients[0].Wifi != "Home" || f.Clients[1].Port != "4" || f.Equipment[1].Above != "aa:00:00:00:00:01" {
			t.Errorf("%+v", f)
		}
		return errorsOf(l.SetPort(ctx, f, "aa:00:00:00:00:01", "4", 30), l.SetWifi(ctx, f, "W/X", 30), l.Block(ctx, "aa:00:00:00:00:09", true))
	})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "calls", o.calls, []string{
		"PUT /S1/switches/AA-00-00-00-00-01/ports/4/profile", "map[profileId:P30]",
		"PATCH /S1/wireless-network/wlans/W/ssids/X/update-basic-config", "map[band:3 name:Home pskSetting:map[securityKey:k] security:3 vlanEnable:true vlanId:30]",
		"POST /S1/clients/AA-00-00-00-00-09/block", "map[]",
	})
	x.Key = model.Ptr("wrong")
	if _, err := Open(t.Context(), x); err == nil {
		t.Error("a wrong secret is accepted")
	}
}

func errorsOf(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func TestUnifiKey(t *testing.T) {
	made := map[string]any{}
	x := at(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-API-Key") != "k" {
			w.WriteHeader(401)
			return
		}
		list := func(s string, n int) {
			_, _ = fmt.Fprintf(w, `{"offset":0,"limit":200,"count":%d,"totalCount":%d,"data":[%s]}`, n, n, s)
		}
		const root = "/proxy/network/integration/v1"
		switch p := strings.TrimPrefix(q.URL.Path, root); {
		case p == "/sites":
			list(`{"id":"s","internalReference":"default","name":"Default"}`, 1)
		case p == "/info":
			_, _ = fmt.Fprint(w, `{"applicationVersion":"10.6"}`)
		case p == "/sites/s/networks" && q.Method == http.MethodPost:
			_ = json.NewDecoder(q.Body).Decode(&made)
		case p == "/sites/s/networks":
			list(`{"id":"n","name":"Default","vlanId":1,"default":true}`, 1)
		case p == "/sites/s/devices":
			list(`{"id":"d","name":"sw","macAddress":"aa:00:00:00:00:01","state":"ONLINE","features":["switching"]}`, 1)
		case p == "/sites/s/clients":
			list(`{"type":"WIRED","macAddress":"aa:00:00:00:00:09","name":"pc","uplinkDeviceId":"d"},{"type":"VPN","name":"v"}`, 2)
		default:
			_, _ = fmt.Fprint(w, `{}`)
		}
	}), api.Controller{Type: "unifi", Key: model.Ptr("k")})
	m := New(filepath.Join(t.TempDir(), "blocked"))
	err := m.With(t.Context(), x, needs, func(ctx context.Context, l Link, f Facts) error {
		if len(f.Clients) != 1 || f.Clients[0].Equipment != "aa:00:00:00:00:01" {
			t.Errorf("%+v", f)
		}
		fs, err := l.Check(ctx, f, needs)
		same(t, "found", ids(fs), []string{"account", "vlan-30"})
		return errorsOf(err, fs[0].Fix(ctx))
	})
	if err != nil || made["management"] != "UNMANAGED" || made["vlanId"] != 30.0 {
		t.Errorf("%v %v", err, made)
	}
}

// TestUnifiKeyEverywhere has a console that takes the key for its web pages too.
func TestUnifiKeyEverywhere(t *testing.T) {
	var calls []string
	settings := map[string]map[string]any{"ntp": {"key": "ntp", "setting_preference": "auto"}, "locale": {"key": "locale", "timezone": "UTC"}}
	nets := []map[string]any{{"_id": "n", "name": "Default", "purpose": "corporate"}}
	status := 200
	x := at(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-API-Key") != "k" {
			w.WriteHeader(401)
			return
		}
		var in map[string]any
		_ = json.NewDecoder(q.Body).Decode(&in)
		if p, ok := strings.CutPrefix(q.URL.Path, "/proxy/network/integration/v1"); ok {
			switch {
			case p == "/sites":
				_, _ = fmt.Fprint(w, `{"totalCount":1,"data":[{"id":"s","internalReference":"abc","name":"Home"}]}`)
			case p == "/sites/s/networks" && q.Method == http.MethodPost:
				nets = append(nets, map[string]any{"_id": "v", "name": in["name"], "purpose": "vlan-only", "vlan_enabled": true, "vlan": in["vlanId"], "dhcpguard_enabled": true, "dhcpd_ip_1": "198.51.100.1"})
			default:
				_, _ = fmt.Fprint(w, `{}`)
			}
			return
		}
		p, ok := strings.CutPrefix(q.URL.Path, "/proxy/network/api/s/abc")
		if !ok {
			t.Errorf("%s %s", q.Method, q.URL.Path) // such as signing in or out
		}
		if status != 200 {
			w.WriteHeader(status)
			return
		}
		if q.Method != http.MethodGet {
			calls = append(calls, q.Method+" "+p+" "+fmt.Sprint(in["cmd"]))
		}
		out := any([]any{})
		switch {
		case p == "/stat/sysinfo":
			out = []any{map[string]any{"version": "11.1.69"}}
		case p == "/rest/networkconf":
			out = nets
		case p == "/rest/networkconf/n":
			for k, v := range in {
				nets[0][k] = v
			}
		case p == "/stat/device":
			out = json.RawMessage(`[{"mac":"02:cc:00:00:00:01","type":"usw","state":1,"uplink":{"type":"wire","uplink_mac":"02:cc:00:00:00:09","uplink_remote_port":3,"port_idx":1},
				"lldp_table":[{"chassis_id":"02:CC:00:00:00:05","chassis_id_subtype":"mac","is_wired":true,"local_port_idx":7,"local_port_name":"Port 7","port_id":"g1"}]},
				{"mac":"02:cc:00:00:00:02","type":"uap","state":1,"uplink":{"type":"wireless","uplink_mac":"02:cc:00:00:00:01"}}]`)
		case p == "/get/setting":
			out = []any{settings["ntp"], settings["locale"]}
		case strings.HasPrefix(p, "/set/setting/"):
			settings[strings.TrimPrefix(p, "/set/setting/")] = in
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"rc": "ok"}, "data": out})
	}), api.Controller{Type: "unifi", Key: model.Ptr("k"), Site: model.Ptr("Home")})
	before, after := fixAll(t, x)
	same(t, "found", before, []string{"dhcp-guard-0", "time", "timezone", "vlan-30"})
	same(t, "left", after, nil)
	m := New(filepath.Join(t.TempDir(), "blocked"))
	calls = nil
	err := m.With(t.Context(), x, needs, func(ctx context.Context, l Link, f Facts) error {
		if e := f.Equipment; len(e) != 2 || e[0].Port != "1" || e[0].AbovePort != "3" || e[0].Wireless || !e[1].Wireless || e[1].Above != "02:cc:00:00:00:01" {
			t.Errorf("%+v", e)
		}
		if n := f.Neighbours; len(n) != 1 || n[0] != (Neighbour{Equipment: "02:cc:00:00:00:01", Port: "7", MAC: "02:cc:00:00:00:05", FarPort: "g1"}) {
			t.Errorf("%+v", n)
		}
		return l.Block(ctx, "02:bb:00:00:00:77", true)
	})
	if err != nil {
		t.Error(err)
	}
	same(t, "calls", calls, []string{"POST /cmd/stamgr block-sta"})
	// An older one refuses, and one that is starting can take it later.
	for code, full := range map[int]bool{401: true, 404: true, 503: false} {
		status = code
		l, err := Open(t.Context(), x)
		if _, ok := l.(*unifiKey); ok != full || (err == nil) != full {
			t.Errorf("%d: %T %v", code, l, err)
		}
	}
}

// TestRealUnifi changes a real controller, so it needs one made for tests:
// UNIFI_TEST=address:8443 UNIFI_USER=... UNIFI_PASSWORD=...
func TestRealUnifi(t *testing.T) {
	x := api.Controller{Name: "c", Type: "unifi", Address: os.Getenv("UNIFI_TEST"), Username: model.Ptr(os.Getenv("UNIFI_USER")), Password: model.Ptr(os.Getenv("UNIFI_PASSWORD"))}
	if x.Address == "" {
		t.Skip("UNIFI_TEST is not set")
	}
	print, trusted, err := Certificate(t.Context(), x)
	if err != nil || trusted {
		t.Fatal(print, trusted, err)
	}
	x.Certificate = &print
	before, after := fixAll(t, x)
	t.Log("found", before, "left", after)
	m := New(filepath.Join(t.TempDir(), "blocked"))
	err = m.With(t.Context(), x, needs, func(ctx context.Context, l Link, f Facts) error {
		t.Logf("%+v", f)
		return errorsOf(l.Block(ctx, "02:bb:00:00:00:77", true), l.Block(ctx, "02:bb:00:00:00:77", false))
	})
	if err != nil {
		t.Error(err)
	}
	x.Password = model.Ptr("wrong")
	if _, err := Open(t.Context(), x); err == nil || !strings.Contains(err.Error(), "refused the user name") {
		t.Errorf("a wrong password: %v", err)
	}
}
