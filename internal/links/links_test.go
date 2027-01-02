package links

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestPPPoE(t *testing.T) {
	c := model.Config{Interfaces: []api.Interface{
		{Name: "wan0", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeNone},
		{Name: "dsl", Type: api.InterfaceTypePppoe, Parent: model.Ptr("wan0"), Mode: api.InterfaceModeNone},
	}, Zones: []api.Zone{{Name: "outside", Interfaces: []string{"dsl"}}}}
	up := map[string]Live{"wan0": {Up: true}}
	for name, x := range map[string]struct {
		live map[string]Live
		log  string
		want string
	}{
		"connected":    {map[string]Live{"wan0": {Up: true}, "dsl": {Up: true}}, "CHAP authentication failed", ""},
		"no port":      {nil, "", "wan0, which carries this connection, is not there"},
		"no cable":     {map[string]Live{"wan0": {}}, "", "has no link"},
		"starting":     {up, "Plugin pppoe.so loaded.\n", "Connecting"},
		"no answer":    {up, "CHAP authentication failed\nTimeout waiting for PADO packets\nUnable to complete PPPoE Discovery phase 1\n", "Nothing answers on wan0"},
		"no session":   {up, "Timeout waiting for PADS packets\n", "does not open a session"},
		"password":     {up, "Timeout waiting for PADO packets\nPPP session is 1\nCHAP authentication failed: E=691 Authentication failure\nCHAP authentication failed\nConnection terminated.\n", "refuses the user name or password. It says: E=691 Authentication failure"},
		"password pap": {up, "PAP authentication failed\nConnection terminated.\n", "refuses the user name or password"},
		"refused":      {up, "PADS: System-Error: no more sessions\n", "It says: no more sessions"},
		"silent":       {up, "PPP session is 1\nLCP: timeout sending Config-Requests\nConnection terminated.\n", "stops answering"},
	} {
		got := problems(c, x.live, func(string) string { return x.log })["dsl"]
		if (x.want == "") != (got == "") || !strings.Contains(got, x.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestSameNetwork(t *testing.T) {
	c := model.Config{Interfaces: []api.Interface{
		{Name: "a", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeDhcp},
		{Name: "b", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic},
	}, Zones: []api.Zone{{Name: "all", Interfaces: []string{"a", "b"}}}}
	live := map[string]Live{"a": {Up: true, Addresses: []string{"192.168.1.50/24", "fe80::1/64"}}, "b": {Up: true, Addresses: []string{"192.168.1.1/24", "fe80::2/64"}}}
	got := problems(c, live, nil)
	if len(got) != 1 || !strings.Contains(got["a"], "192.168.1.0/24, is also in use on b") {
		t.Error(got)
	}
	live["b"] = Live{Addresses: []string{"192.168.2.1/24", "fe80::2/64"}}
	if got := problems(c, live, nil); len(got) != 0 {
		t.Error(got)
	}
	c.Interfaces[1].Mode = api.InterfaceModeDhcp
	live["b"] = live["a"]
	if got := problems(c, live, nil); len(got) != 1 {
		t.Error(got)
	}
}

func TestNoZone(t *testing.T) {
	c := model.Config{Interfaces: []api.Interface{
		{Name: "a", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic},
		{Name: "member", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeNone},
		{Name: "dsl", Type: api.InterfaceTypePppoe, Mode: api.InterfaceModeNone},
	}}
	got := problems(c, map[string]Live{"a": {Up: true}, "member": {Up: true}, "dsl": {Up: true}}, nil)
	if len(got) != 2 || !strings.Contains(got["a"]+got["dsl"], "in no zone") {
		t.Error(got)
	}
}
