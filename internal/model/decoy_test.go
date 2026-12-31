package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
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
