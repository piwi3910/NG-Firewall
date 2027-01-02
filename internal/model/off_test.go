package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

func offConfig() Config {
	c := Config{
		System: api.System{Hostname: "fw"},
		Interfaces: []api.Interface{
			{Name: "eth0", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.1.1/24"}},
			{Name: "eth1", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.2.1/24"}},
			{Name: "eth1.5", Type: api.InterfaceTypeVlan, Mode: api.InterfaceModeStatic, Parent: Ptr("eth1"), VlanId: Ptr(5), Addresses: &[]string{"192.168.5.1/24"}},
		},
		Zones:  []api.Zone{{Name: "lan", Interfaces: []string{"eth0", "eth1", "eth1.5"}}},
		Routes: []api.Route{{Destination: "10.0.0.0/8", Gateway: "192.168.1.2"}},
		Dhcp:   []api.DhcpServer{{Interface: "eth1", Start: "192.168.2.10", End: "192.168.2.20"}},
		Policies: []api.Policy{
			{Name: "manage", From: "lan", To: Firewall, Action: api.PolicyActionAllow},
		},
	}
	Normalize(&c)
	Link(Config{}, &c)
	return c
}

func problemsOf(ps []api.Problem) string {
	var out []string
	for _, p := range ps {
		out = append(out, strings.Join(p.Path, ".")+": "+p.Message)
	}
	return strings.Join(out, "\n")
}

func TestOffIsLeftOut(t *testing.T) {
	c := offConfig()
	c.Routes[0].Disabled, c.Dhcp[0].Disabled = Ptr(true), Ptr(true)
	if ps := Validate(c); len(ps) > 0 {
		t.Fatal(problemsOf(ps))
	}
	if e := Effective(c); len(e.Routes)+len(e.Dhcp) != 0 {
		t.Errorf("still there: %v %v", e.Routes, e.Dhcp)
	}
	if len(c.Routes) != 1 || len(c.Dhcp) != 1 {
		t.Error("the configuration itself changed")
	}
	// It must be right when somebody turns it on again.
	c.Routes[0].Gateway = "nonsense"
	if s := problemsOf(Validate(c)); !strings.Contains(s, "routes.10.0.0.0/8") {
		t.Errorf("a wrong route that is off passes: %q", s)
	}
}

func TestInterfaceOff(t *testing.T) {
	c := offConfig()
	c.Interfaces[1].Disabled = Ptr(true)
	for name, want := range map[string]bool{"eth0": false, "eth1": true, "eth1.5": true, "none": false} {
		if got := InterfaceOff(c, name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	// What names it stays, and another one can take over its network meanwhile.
	c.Interfaces[0].Addresses = &[]string{"192.168.1.1/24", "192.168.2.1/24"}
	if ps := Validate(c); len(ps) > 0 {
		t.Error(problemsOf(ps))
	}
	c.Interfaces[1].Disabled = nil
	if s := problemsOf(Validate(c)); !strings.Contains(s, "overlaps") {
		t.Errorf("turning it on again must be refused: %q", s)
	}
}

func TestOffButNeeded(t *testing.T) {
	c := offConfig()
	c.Sdwan = &api.Sdwan{Lines: &[]api.SdwanLine{{Name: "a", Interface: "eth0", Gateway: Ptr("192.168.1.2")}, {Name: "b", Interface: "eth1", Gateway: Ptr("192.168.2.2"), Disabled: Ptr(true)}}}
	c.Zones = append(c.Zones, api.Zone{Name: "other", Interfaces: []string{}})
	c.Policies = append(c.Policies, api.Policy{Name: "out", From: "lan", To: "other", Action: api.PolicyActionAllow, WayOut: &api.PolicyWayOut{Lines: &[]string{"b"}}})
	if s := problemsOf(Validate(c)); !strings.Contains(s, "b is turned off") {
		t.Errorf("%q", s)
	}
}

func TestTurn(t *testing.T) {
	c := offConfig()
	c.Actions = &[]api.Action{{Name: "stop", Type: api.ActionTypeTurnOff, Kind: Ptr(api.ActionKindRoute), Item: Ptr("10.0.0.0/8")}, {Name: "close", Type: api.ActionTypeTurnOff, Kind: Ptr(api.ActionKindPolicy), Item: Ptr("manage")}}
	if ps := Validate(c); len(ps) > 0 {
		t.Fatal(problemsOf(ps))
	}
	if err := Turn(&c, "routes", "10.0.0.0/8", false); err != nil || !Bool(c.Routes[0].Disabled) {
		t.Fatal(err, c.Routes)
	}
	if ps := Validate(c); len(ps) > 0 { // an action can turn it on again
		t.Error(problemsOf(ps))
	}
	if err := Turn(&c, "routes", "10.0.0.0/8", true); err != nil || c.Routes[0].Disabled != nil {
		t.Error(err, c.Routes)
	}
	// Names follow, in the one list that is meant.
	c, err := RenameEntry(c, "", "policies", "manage", "admin")
	if err != nil || *(*c.Actions)[1].Item != "admin" {
		t.Error(err, *(*c.Actions)[1].Item)
	}
	for k := range switchLists {
		if n, _ := listOf(schema.Root, nil, SwitchList(string(k))); n == nil || n.ByJSON("disabled") == nil {
			t.Errorf("%s cannot be turned off", k)
		}
	}
}
