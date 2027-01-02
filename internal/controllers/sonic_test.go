package controllers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestSonic(t *testing.T) {
	const root = "/restconf/data/"
	vlans := []string{`{"name":"Vlan10","vlanid":10,"description":"office"}`}
	trunk, lldp, ntp := "10", false, ""
	on := true
	var calls []string
	x := at(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if u, p, _ := q.BasicAuth(); u != "admin" || p != "secret" {
			w.WriteHeader(401)
			return
		}
		path := strings.TrimPrefix(q.URL.EscapedPath(), root)
		if q.Method == http.MethodPatch {
			var in map[string]any
			_ = json.NewDecoder(q.Body).Decode(&in)
			b, _ := json.Marshal(in)
			calls = append(calls, path+" "+string(b))
			switch {
			case path == "openconfig-interfaces:interfaces":
				vlans = append(vlans, `{"name":"Vlan30","vlanid":30}`)
			case path == "openconfig-interfaces:interfaces/interface=Eth1%2F2/config":
				on = strings.Contains(string(b), `{"enabled":true}`)
			case strings.Contains(string(b), "trunk-vlans"):
				trunk = `10,"30..31"`
			case strings.HasPrefix(path, "openconfig-lldp"):
				lldp = true
			case strings.HasPrefix(path, "openconfig-system"):
				ntp = `{"address":"192.0.2.1"}`
			}
			w.WriteHeader(204)
			return
		}
		out := map[string]string{
			"sonic-device-metadata:sonic-device-metadata/DEVICE_METADATA/DEVICE_METADATA_LIST=localhost": `{"sonic-device-metadata:DEVICE_METADATA_LIST":[{"hostname":"leaf","hwsku":"Example-48","mac":"02:cc:00:00:00:01"}]}`,
			"openconfig-interfaces:interfaces": `{"openconfig-interfaces:interfaces":{"interface":[{"name":"Vlan10"},{"name":"eth0"},
				{"name":"Eth1/1","state":{"oper-status":"UP"},"openconfig-if-ethernet:ethernet":{"openconfig-vlan:switched-vlan":{"config":{"trunk-vlans":[` + trunk + `]}}}},
				{"name":"Eth1/2","config":{"enabled":` + fmt.Sprint(on) + `},"state":{"oper-status":"UP"},"openconfig-if-ethernet:ethernet":{"openconfig-vlan:switched-vlan":{"config":{"access-vlan":10}}}},{"name":"Eth1/3","state":{"oper-status":"DOWN"}}]}}`,
			"sonic-vlan:sonic-vlan": `{"sonic-vlan:sonic-vlan":{"VLAN":{"VLAN_LIST":[` + strings.Join(vlans, ",") + `]}}}`,
			"openconfig-network-instance:network-instances/network-instance=default/fdb/mac-table/entries": `{"openconfig-network-instance:entries":{"entry":[
				{"mac-address":"02:00:00:00:00:01","vlan":10,"interface":{"interface-ref":{"state":{"interface":"Eth1/1"}}}},{"mac-address":"02:bb:00:00:00:01","vlan":10,"interface":{"interface-ref":{"config":{"interface":"Eth1/2"}}}}]}}`,
			"openconfig-lldp:lldp/config": fmt.Sprintf(`{"openconfig-lldp:config":{"enabled":%t}}`, lldp),
			"openconfig-lldp:lldp/interfaces": `{"openconfig-lldp:interfaces":{"interface":[{"name":"Eth1/3","neighbors":{"neighbor":[{"id":"1","state":{"chassis-id":"02:CC:00:00:00:07","system-name":"spine","port-id":"Eth9"},
				"capabilities":{"capability":[{"state":{"name":"openconfig-lldp-types:MAC_BRIDGE","enabled":true}},{"state":{"name":"openconfig-lldp-types:WLAN_ACCESS_POINT","enabled":false}}]}}]}},{"name":"Eth1/1"}]}}`,
			"openconfig-system:system/ntp": `{"openconfig-system:ntp":{"servers":{"server":[` + ntp + `]}}}`,
		}[path]
		if out == "" {
			w.WriteHeader(404)
			return
		}
		_, _ = fmt.Fprint(w, out)
	}), api.Controller{Type: "sonic", Username: model.Ptr("admin"), Password: model.Ptr("secret")})
	before, after := fixAll(t, x)
	same(t, "found", before, []string{"lldp", "time", "vlan-30"})
	same(t, "left", after, nil)
	if i := slices.IndexFunc(calls, func(s string) bool { return strings.HasSuffix(s, `{"openconfig-vlan:config":{"trunk-vlans":[30]}}`) }); i < 0 || !strings.Contains(calls[i], "interface="+url.PathEscape("Eth1/1")+"/") {
		t.Errorf("the port to the firewall does not carry the VLAN: %q", calls)
	}
	m := New(filepath.Join(t.TempDir(), "blocked"))
	if err := m.With(t.Context(), x, needs, func(_ context.Context, _ Link, f Facts) error {
		if n := f.Neighbours; len(n) != 1 || n[0] != (Neighbour{Equipment: "02:cc:00:00:00:01", Port: "Eth1/3", MAC: "02:cc:00:00:00:07", Name: "spine", FarPort: "Eth9", Kind: "switch"}) {
			t.Errorf("%+v", n)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
	if err := m.SetPort(t.Context(), x, needs, "02:cc:00:00:00:01", "Eth1/1", 30); err == nil {
		t.Error("the port to the firewall can be moved")
	}
	if err := m.SetPort(t.Context(), x, needs, "02:cc:00:00:00:01", "Eth1/2", 30); err != nil || !strings.HasSuffix(calls[len(calls)-1], `{"access-vlan":30}}`) {
		t.Errorf("%v %q", err, calls[len(calls)-1])
	}
	if err := m.Switch(t.Context(), x, needs, "Eth1/2", false); err != nil || on || !strings.HasSuffix(calls[len(calls)-1], `/config {"openconfig-interfaces:config":{"enabled":false}}`) {
		t.Errorf("%v %q", err, calls[len(calls)-1])
	}
	if err := m.Restart(t.Context(), x, needs, ""); err == nil || !strings.Contains(err.Error(), "cannot restart leaf") {
		t.Errorf("a restart that SONiC does not offer: %v", err)
	}
	x.Password = model.Ptr("wrong")
	if _, err := Open(t.Context(), x); err == nil || !strings.Contains(err.Error(), "refused the user name") {
		t.Errorf("a wrong password: %v", err)
	}
}
