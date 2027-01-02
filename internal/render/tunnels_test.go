package render

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestPublishers(t *testing.T) {
	r := files(model.Config{Interfaces: []api.Interface{
		{Name: "pg0", Type: api.InterfaceTypePangolin, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.255.78.1/30"},
			Pangolin: &api.PangolinSettings{Endpoint: model.Ptr("https://pangolin.example.com/"), SiteId: model.Ptr("site"), Secret: model.Ptr(`se"cret`)}},
		{Name: "ng0", Type: api.InterfaceTypeNgrok, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.255.79.1/30"},
			Ngrok: &api.NgrokSettings{Authtoken: model.Ptr("token"), Endpoints: &[]api.NgrokEndpoint{
				{Name: "web", Address: "2001:db8::1", Port: 80},
				{Name: "raw", Address: "192.168.1.11", Port: 22, Protocol: model.Ptr(api.NgrokEndpointProtocolTcp)},
				{Name: "tls", Address: "192.168.1.11", Port: 443, Protocol: model.Ptr(api.NgrokEndpointProtocolTls), Url: model.Ptr("tls://a.example.com")},
				{Name: "own", Address: "192.168.1.12", Port: 443, Protocol: model.Ptr(api.NgrokEndpointProtocolHttpsNoVerify)},
				{Name: "checked", Address: "wiki.example.com", Port: 443, Protocol: model.Ptr(api.NgrokEndpointProtocolHttps)},
			}}},
	}})
	var p map[string]any
	if err := json.Unmarshal([]byte(r.Files[PangolinFile].Content), &p); err != nil {
		t.Fatal(err)
	}
	// Without disableSsh the server can open a shell on the firewall.
	if p["endpoint"] != "https://pangolin.example.com" || p["secret"] != `se"cret` || p["disableSsh"] != true || p["dns"] != "10.255.78.1" || p["metricsAdminAddr"] != "10.255.78.2:20242" {
		t.Errorf("%v", p)
	}
	has(t, "ngrok", r.Files[NgrokFile].Content, `"state": "10.255.79.2:20243"`, `"url": "",
      "upstream": "http://[2001:db8::1]:80"`, `"url": "tcp://",
      "upstream": "tcp://192.168.1.11:22"`, `"url": "tls://a.example.com",
      "upstream": "tcp://192.168.1.11:443"`, `"upstream": "https://192.168.1.12:443",
      "noVerify": true`, `"upstream": "https://wiki.example.com:443"
`)
	has(t, "environment", r.Files[NgrokEnv].Content, "INTERFACE=ng0\nOWN=10.255.79.1/30\nPROGRAM=10.255.79.2/30\n")
	for _, f := range []string{PangolinFile, NgrokFile} {
		if r.Files[f].Mode != 0o600 {
			t.Errorf("%s can be read by others", f)
		}
	}
	var units []string
	for _, u := range r.Units {
		units = append(units, u.Name+" "+u.Interface)
	}
	for _, u := range []string{PangolinNet + " pg0", PangolinUnit + " pg0", NgrokNet + " ng0", NgrokUnit + " ng0"} {
		if !slices.Contains(units, u) {
			t.Errorf("no unit %s in %v", u, units)
		}
	}
}

func TestZerotier(t *testing.T) {
	member := func(name, id string, networks ...string) api.Interface {
		return api.Interface{Name: name, Type: api.InterfaceTypeZerotier, Mode: api.InterfaceModeNone, Zerotier: &api.ZerotierSettings{NetworkId: &id, Networks: &networks}}
	}
	c := model.Config{Interfaces: []api.Interface{member("zt0", "8056c2e21c000001", "10.147.17.0/24", "192.168.9.0/24"), member("zt1", "8056c2e21c000002", "1::/8"), member("zt2", "8056c2e21c000003", "10.1.0.0/16")}}
	c.Interfaces[2].Disabled = model.Ptr(true)
	r := files(c)
	// A single short network would mean yes, which accepts everything.
	if got, want := r.Files[ZerotierNetworks].Content, "8056c2e21c000001 zt0 10.147.17.0/24,192.168.9.0/24\n8056c2e21c000002 zt1 1::/8,1::/8\n"; got != want {
		t.Errorf("networks:\n%s", got)
	}
	has(t, "settings", r.Files[ZerotierFile].Content, `"portMappingEnabled": false`, `"primaryPort": 9993`, `"zt0"`)
	if n := strings.Count(strings.Join(vpnInput(c), "\n"), "udp dport 9993 accept"); n != 1 {
		t.Errorf("the port is open %d times", n)
	}
	if len(r.Units) != 1 || r.Units[0].Interface != "zt0" {
		t.Errorf("units: %+v", r.Units)
	}
	c.Interfaces = c.Interfaces[2:]
	if r := files(c); len(r.Units) != 0 {
		t.Errorf("a service without a network: %+v", r.Units)
	}
}
