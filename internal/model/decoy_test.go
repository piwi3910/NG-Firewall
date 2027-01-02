package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestDecoy(t *testing.T) {
	c := Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.0.2.1/24"}}},
		Dhcp:       []api.DhcpServer{{Interface: "lan0", Start: "192.0.2.10", End: "192.0.2.20"}},
		Decoy:      &api.Decoy{Enabled: Ptr(true), Addresses: &[]string{"192.0.2.250"}},
	}
	e := Effective(Effective(c))
	if got := *e.Interfaces[0].Addresses; !slices.Equal(got, []string{"192.0.2.1/24", "192.0.2.250/32"}) || len(*c.Interfaces[0].Addresses) != 1 {
		t.Errorf("addresses %v, before %v", got, *c.Interfaces[0].Addresses)
	}
	for address, want := range map[string]string{
		"192.0.2.250": "", "192.0.2.15": "hands out", "192.0.2.1": "itself", "192.0.2.255": "last", "198.51.100.1": "not on a network", "2001:db8::1": "not an IPv4",
	} {
		c.Decoy.Addresses = &[]string{address}
		v := &checker{c: Effective(c)}
		v.decoy()
		if want == "" && len(v.problems) > 0 || want != "" && (len(v.problems) == 0 || !strings.Contains(v.problems[0].Message, want)) {
			t.Errorf("%s: %v", address, v.problems)
		}
	}
}

func TestDecoyBehindARouter(t *testing.T) {
	c := Config{
		Interfaces: []api.Interface{{Name: "lan", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeDhcp}, {Name: "iot", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.0.2.1/24"}}},
		Decoy:      &api.Decoy{Enabled: Ptr(true), Interface: Ptr("lan"), Addresses: &[]string{"192.168.10.250", "192.0.2.250"}},
	}
	problems := func() []api.Problem {
		v := &checker{c: Effective(c)}
		v.decoy()
		return v.problems
	}
	if p := problems(); len(p) > 0 {
		t.Error(p)
	}
	e := Effective(Effective(c))
	if a, b := List(e.Interfaces[0].Addresses), List(e.Interfaces[1].Addresses); !slices.Equal(a, []string{"192.168.10.250/32"}) || !slices.Equal(b, []string{"192.0.2.1/24", "192.0.2.250/32"}) {
		t.Error(a, b)
	}
	c.Decoy.Interface = Ptr("iot")
	if p := problems(); len(p) != 2 {
		t.Error(p)
	}
}
