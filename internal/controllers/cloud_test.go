package controllers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Imitations, written after the documentation of these services.

func TestVlanIn(t *testing.T) {
	for list, want := range map[string]bool{"all": true, "ALL": true, "1,10-20": true, "15": true, "1,16-20": false, "": false, "x, 15": true} {
		if vlanIn(list, 15) != want {
			t.Errorf("15 in %q", list)
		}
	}
}

func TestMeraki(t *testing.T) {
	moment = time.Millisecond
	defer func() { moment = time.Second }()
	port, ssid, policy, zone := map[string]any{"portId": "1", "type": "trunk", "vlan": 1, "allowedVlans": "1,10"}, map[string]any{"number": 0, "name": "Home", "enabled": true, "ipAssignmentMode": "NAT mode"}, map[string]any{"defaultPolicy": "allow"}, "America/Los_Angeles"
	two := map[string]any{"portId": "2", "type": "access", "vlan": 10}
	busy := 1
	var last string
	x := at(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "Bearer secret" {
			w.WriteHeader(401)
			return
		}
		if busy--; busy == 0 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			return
		}
		path := strings.TrimPrefix(q.URL.Path, "/api/v1")
		if q.Method != http.MethodGet {
			b, _ := io.ReadAll(q.Body)
			last = q.Method + " " + path + " " + string(b)
			into := map[string]*map[string]any{"/devices/Q1/switch/ports/1": &port, "/devices/Q1/switch/ports/2": &two, "/networks/N1/wireless/ssids/0": &ssid, "/networks/N1/switch/dhcpServerPolicy": &policy}[path]
			if into != nil {
				_ = json.Unmarshal(b, into)
			} else if path == "/networks/N1" {
				zone = needs.Timezone
			}
			_, _ = io.WriteString(w, "{}")
			return
		}
		out, ok := map[string]any{
			"/organizations":                          []any{map[string]any{"id": "1"}},
			"/organizations/1/networks":               []any{map[string]any{"id": "N0", "name": "Other"}, map[string]any{"id": "N1", "name": "Office", "timeZone": zone}},
			"/organizations/1/devices":                []any{map[string]any{"serial": "Q1", "name": "sw", "mac": "02:cc:00:00:00:01", "model": "MS", "productType": "switch"}, map[string]any{"serial": "Q2", "mac": "02:cc:00:00:00:02", "productType": "wireless"}},
			"/organizations/1/devices/availabilities": []any{map[string]any{"serial": "Q1", "status": "online"}, map[string]any{"serial": "Q2", "status": "offline"}},
			"/devices/Q1/switch/ports":                []any{port, two},
			"/devices/Q1/switch/ports/statuses":       []any{map[string]any{"portId": "1", "status": "Connected"}},
			"/networks/N1/wireless/ssids":             []any{ssid, map[string]any{"number": 1, "name": "Unconfigured SSID 2"}},
			"/networks/N1/switch/dhcpServerPolicy":    policy,
			"/networks/N1/topology/linkLayer": json.RawMessage(`{"nodes":[{"derivedId":"1","mac":"02:cc:00:00:00:01","type":"device"},{"derivedId":"2","mac":"02:cc:00:00:00:07","type":"discovered","discovered":{"lldp":{"systemName":"closet","systemCapabilities":["S-VLAN Component of a VLAN Bridge"]}}}],
				"links":[{"ends":[{"node":{"derivedId":"2","type":"discovered"},"discovered":{"lldp":{"portId":"g1"}}},{"node":{"derivedId":"1","type":"device"},"discovered":{"lldp":{"portId":"2"},"cdp":{"portId":"Port 2"}}}]}]}`),
			"/networks/N1/clients": []any{map[string]any{"mac": fwMAC, "recentDeviceMac": "02:cc:00:00:00:01", "switchport": "1", "status": "Online"},
				map[string]any{"mac": "02:bb:00:00:00:01", "description": "Phone", "recentDeviceMac": "02:cc:00:00:00:02", "ssid": "Home", "status": "Online", "switchport": nil}, map[string]any{"mac": "02:bb:00:00:00:02", "status": "Offline"}},
		}[path]
		if !ok {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}), api.Controller{Type: api.ControllerTypeMeraki, Key: model.Ptr("secret"), Site: model.Ptr("office")})
	before, after := fixAll(t, x)
	same(t, "found", before, []string{"dhcp-guard", "nat-0", "timezone", "vlan-30"})
	same(t, "left", after, nil)
	if port["allowedVlans"] != "1,10,30" || port["type"] != "trunk" {
		t.Errorf("%v", port)
	}
	l, err := Open(t.Context(), x)
	if err != nil {
		t.Fatal(err)
	}
	f, err := l.Facts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.mark(needs)
	if n := f.Neighbours; len(n) != 1 || n[0] != (Neighbour{Equipment: "02:cc:00:00:00:01", Port: "2", MAC: "02:cc:00:00:00:07", Name: "closet", FarPort: "g1", Kind: "switch"}) {
		t.Errorf("%+v", n)
	}
	if len(f.Clients) != 2 || f.Clients[1].Wifi != "Home" || len(f.Wifi) != 1 || !f.Equipment[0].Up || f.Equipment[1].Up || f.network(30) == nil || f.network(30).Name != "iot" || f.network(99) != nil {
		t.Errorf("%+v", f)
	}
	m := New(filepath.Join(t.TempDir(), "blocked"))
	if err := m.SetPort(t.Context(), x, needs, "02:cc:00:00:00:01", "1", 30); err == nil {
		t.Error("the port to the firewall can be moved")
	}
	if err := m.SetPort(t.Context(), x, needs, "02:cc:00:00:00:01", "2", 30); err != nil || last != `PUT /devices/Q1/switch/ports/2 {"vlan":30}` {
		t.Errorf("%v %s", err, last)
	}
	if err := m.SetWifi(t.Context(), x, needs, "0", 30); err != nil || ssid["defaultVlanId"] != 30.0 {
		t.Errorf("%v %v", err, ssid)
	}
	if err := l.Block(t.Context(), "02:bb:00:00:00:01", true); err != nil || !strings.Contains(last, `"Blocked"`) {
		t.Errorf("%v %s", err, last)
	}
	x.Site = model.Ptr("nowhere")
	if _, err := Open(t.Context(), x); err == nil {
		t.Error("a network that is not there")
	}
}

func TestNebula(t *testing.T) {
	ports := []map[string]any{{"portNum": 1, "enabled": true, "trunk": true, "portVid": 1, "allowedVLAN": []any{"1", "10-20"}, "hasPse": true, "pseEnabled": true}, {"portNum": 2, "enabled": true, "trunk": false, "portVid": 10, "allowedVLAN": []any{}}}
	var calls []string
	x := at(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("X-ZyxelNebula-API-Key") != "secret" {
			w.WriteHeader(403)
			return
		}
		path := strings.TrimPrefix(q.URL.Path, "/v1/nebula")
		if q.Method != http.MethodGet {
			b, _ := io.ReadAll(q.Body)
			calls = append(calls, q.Method+" "+path+" "+string(b))
			if strings.HasSuffix(path, "/port-settings") {
				var in map[string]any
				_ = json.Unmarshal(b, &in)
				for _, p := range ports {
					if fmt.Sprint(p["portNum"]) == fmt.Sprint(in["portNum"]) {
						for k, v := range in {
							p[k] = v
						}
					}
				}
			}
			if q.Method == http.MethodDelete && strings.Contains(path, "/sw-") {
				w.WriteHeader(400)
			}
			return
		}
		out, ok := map[string]any{
			"/organizations":                 []any{map[string]any{"orgId": "o"}},
			"/organizations/o/sites":         []any{map[string]any{"siteId": "s", "name": "Home"}},
			"/organizations/o/sites/devices": []any{map[string]any{"siteId": "s", "devices": []any{map[string]any{"devId": "d", "name": "sw", "mac": "02:cc:00:00:00:01", "type": "SW"}, map[string]any{"devId": "a", "mac": "02:cc:00:00:00:02", "type": "AP"}}}},
			"/s/sw/d/port-settings":          ports,
			"/s/sw/d/ports-status":           []any{map[string]any{"portNum": 1, "linkSpeed": "1000M"}, map[string]any{"portNum": 2, "linkSpeed": "down"}},
			"/s/sw/d/l2-mac-table":           []any{map[string]any{"macAddress": fwMAC, "vlan": 1, "portNum": 1}, map[string]any{"macAddress": "02:bb:00:00:00:01", "vlan": 10, "portNum": 2}},
		}[path]
		if !ok {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}), api.Controller{Type: api.ControllerTypeNebula, Key: model.Ptr("secret")})
	before, after := fixAll(t, x)
	same(t, "found", before, []string{"vlan-30"})
	same(t, "left", after, nil)
	if want := `{"allowedVLAN":["1","10-20","30"],"enabled":true,"portNum":1,"portVid":1,"pseEnabled":true,"trunk":true}`; len(calls) != 1 || !strings.HasSuffix(calls[0], want) {
		t.Errorf("%q", calls)
	}
	m := New(filepath.Join(t.TempDir(), "blocked"))
	if err := m.SetPort(t.Context(), x, needs, "02:cc:00:00:00:01", "2", 30); err != nil || !strings.Contains(calls[1], `"portVid":30,"pseEnabled":null`) {
		t.Errorf("%v %q", err, calls)
	}
	l, err := Open(t.Context(), x)
	if err != nil {
		t.Fatal(err)
	}
	f, err := l.Facts(t.Context())
	if err != nil || len(f.Clients) != 2 || !f.Equipment[0].Ports[0].Up || f.Equipment[0].Ports[1].Up || f.Equipment[1].Kind != api.ControllerEquipmentKindAccessPoint {
		t.Errorf("%v %+v", err, f)
	}
	calls = nil
	if err := l.Block(t.Context(), "02:bb:00:00:00:01", true); err != nil || len(calls) != 2 || !strings.Contains(calls[1], `"vid":10`) {
		t.Errorf("%v %q", err, calls)
	}
	if err := l.Block(t.Context(), "02:bb:00:00:00:01", false); err != nil || len(calls) != 4 {
		t.Errorf("%v %q", err, calls)
	}
}

// signed answers the request for a token, and leaves the rest to h.
func signed(t *testing.T, path string, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == path {
			if q.FormValue("client_id") != "id" || q.FormValue("client_secret") != "secret" || q.FormValue("grant_type") != "client_credentials" {
				w.WriteHeader(401)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"token"}`)
			return
		}
		if q.Header.Get("Authorization") != "Bearer token" {
			t.Errorf("%s without a token", q.URL.Path)
		}
		h(w, q)
	})
}

func TestReadOnlyServices(t *testing.T) {
	old, tokens := signIn, arubaTokens
	defer func() { signIn, arubaTokens = old, tokens }()
	answers := map[string][]string{
		"/network-monitoring/v1/devices": {`{"items":[{"serialNumber":"S1","macAddress":"02:cc:00:00:00:01","deviceName":"sw","deviceType":"SWITCH","status":"ONLINE","siteName":"Home"}],"next":null}`},
		"/network-monitoring/v1/clients": {
			`{"items":[{"macAddress":"02:bb:00:00:00:01","clientName":"Printer","connectedDeviceSerial":"S1","clientConnectionType":"Wired","port":"1/1/2","status":"Connected"}],"next":"2"}`,
			`{"items":[{"macAddress":"02:bb:00:00:00:02","connectedDeviceSerial":"S9","connectedTo":"hall","connectedDeviceType":"ACCESS_POINT","clientConnectionType":"Wireless","port":null,"wlanName":"Home","status":"Connected"}],"next":null}`},
		"/venues/aps/clients/query":      {`{"data":[{"macAddress":"02:bb:00:00:00:02","apInformation":{"macAddress":"02:cc:00:00:00:02","name":"hall"},"networkInformation":{"ssid":"Home"}}],"totalCount":1}`},
		"/venues/switches/clients/query": {`{"data":[{"clientMac":"02:bb:00:00:00:01","switchMac":"02:cc:00:00:00:01","switchName":"sw","switchPort":"1/1/2"}],"totalCount":1}`},
	}
	h := func(w http.ResponseWriter, q *http.Request) {
		a := answers[q.URL.Path]
		if len(a) == 0 {
			w.WriteHeader(404)
			return
		}
		i := 0
		if q.URL.Query().Get("next") == "2" {
			i = 1
		}
		_, _ = io.WriteString(w, a[i])
	}
	for _, c := range []struct {
		kind api.ControllerType
		path string
	}{{api.ControllerTypeAruba, "/token"}, {api.ControllerTypeRuckus, "/oauth2/token/tenant"}} {
		s := httptest.NewTLSServer(signed(t, c.path, h))
		defer s.Close()
		signIn, arubaTokens = s.Client(), s.URL+"/token"
		x := api.Controller{Name: "c", Type: c.kind, Address: strings.TrimPrefix(s.URL, "https://"), Certificate: model.Ptr(fingerprint(s.Certificate())), ClientId: model.Ptr("id"), Key: model.Ptr("secret")}
		if c.kind == api.ControllerTypeRuckus {
			x.Site = model.Ptr("tenant")
		}
		l, err := Open(t.Context(), x)
		if err != nil {
			t.Fatal(c.kind, err)
		}
		f, err := l.Facts(t.Context())
		if err != nil || len(f.Equipment) != 2 || len(f.Clients) != 2 {
			t.Fatalf("%s: %v %+v", c.kind, err, f)
		}
		for _, y := range f.Clients {
			i := slices.IndexFunc(f.Equipment, func(e Equipment) bool { return e.MAC == y.Equipment })
			if i < 0 || y.MAC == "02:bb:00:00:00:01" && (f.Equipment[i].Name != "sw" || y.Port != "1/1/2") || y.MAC == "02:bb:00:00:00:02" && (f.Equipment[i].Name != "hall" || y.Wifi != "Home" || y.Port != "") {
				t.Errorf("%s: %+v at %+v", c.kind, y, f.Equipment)
			}
		}
		found, err := l.Check(t.Context(), f, needs)
		if err != nil || len(found) != 1 || found[0].Fix != nil {
			t.Errorf("%s: %v %+v", c.kind, err, found)
		}
		x.Key = model.Ptr("wrong")
		if _, err := Open(t.Context(), x); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: %v", c.kind, err)
		}
	}
}
