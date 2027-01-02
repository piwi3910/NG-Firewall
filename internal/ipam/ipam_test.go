package ipam

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func config() model.Config {
	dhcp := api.AllocationUseDhcp
	c := model.Config{
		System:     api.System{Hostname: "hub"},
		Interfaces: []api.Interface{{Name: "lan", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"home"}}},
		Subnets: &[]api.Subnet{
			{Name: "all", Prefix: "10.0.0.0/8"},
			{Name: "rome", Prefix: "10.2.0.0/16", Firewalls: &[]string{"rome"}},
			{Name: "home", Prefix: "10.1.1.0/28"},
			{Name: "six", Prefix: "fd00:1::/48"},
		},
		Allocations: &[]api.Allocation{
			{Name: "nas", Subnet: "home", Address: "10.1.1.2", Mac: model.Ptr("00:11:22:33:44:55")},
			{Name: "pool", Subnet: "home", Address: "10.1.1.8-10.1.1.11", Use: &dhcp},
		},
	}
	model.Normalize(&c)
	return c
}

func get(t *testing.T, s string, err error) string {
	t.Helper()
	if err != nil {
		return "error: " + err.Error()
	}
	return s
}

func TestFree(t *testing.T) {
	c := model.Effective(config())
	rome := "rome"
	uses := Own(c, Live{Leases: []api.Lease{{Address: "10.1.1.3", Mac: "aa:aa:aa:aa:aa:aa"}}, Seen: map[string]string{"10.1.1.4": "bb:bb:bb:bb:bb:bb"}})
	uses = Join(uses, []api.AddressUse{{Address: "10.0.0.0/24", Kind: "network", Name: "old", Firewall: &rome}, {Address: "10.2.0.0/24", Kind: "network", Name: "lan", Firewall: &rome}})
	p := New(c, uses, func(string) bool { return false })
	one := func(n string, count int) string { s, err := p.Free(n, count); return get(t, s, err) }
	network := func(n string, bits int) string { s, err := p.FreeNetwork(n, bits); return get(t, s, err) }
	for got, want := range map[string]string{
		one("home", 1): "10.1.1.5", // .1 is the firewall, .2 planned, .3 leased, .4 seen
		one("home", 3): "10.1.1.5-10.1.1.7",
		one("home", 4): "error: home has no 4 free addresses in a row left",
		// Rome uses the first network and all of 10.2, home is in 10.1.1.
		network("all", 24):  "10.0.1.0/24",
		network("all", 16):  "10.3.0.0/16",
		network("rome", 24): "10.2.1.0/24",
		network("home", 30): "error: all of home is one network already, at lan",
		network("six", 64):  "fd00:1::/64",
		one("six", 1):       "fd00:1::2",
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	s := p.Status()
	for _, x := range s.Subnets {
		if x.Name == "home" && (*x.Total != 14 || *x.Used != 8 || *x.NextFree != "10.1.1.5" || x.Depth != 1) {
			t.Errorf("home: %+v used %d", x, *x.Used)
		}
		if x.Name == "six" && x.Total != nil {
			t.Error("a number of addresses that nobody can read")
		}
	}
}

func TestWhoMayAllocate(t *testing.T) {
	client := api.CentralRoleClient
	c := config()
	c.Central = &api.Central{Role: &client, Name: model.Ptr("rome")}
	l := append(*c.Subnets, api.Subnet{Name: "both", Prefix: "10.9.0.0/24", Firewalls: &[]string{"rome", "oslo"}},
		api.Subnet{Name: "oslo", Prefix: "10.3.0.0/16", Firewalls: &[]string{"oslo"}}, api.Subnet{Name: "mine", Prefix: "192.168.9.0/24"})
	c.Subnets = &l
	p := New(model.Effective(c), nil, func(n string) bool { return n != "mine" })
	for n, ok := range map[string]bool{"rome": true, "mine": true, "oslo": false, "both": false, "home": false} {
		if _, err := p.Free(n, 1); (err == nil) != ok {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestWarnings(t *testing.T) {
	server := api.CentralRoleServer
	c := config()
	c.Central = &api.Central{Role: &server}
	c = model.Effective(c)
	oslo, rome := "oslo", "rome"
	uses := Join(Own(c, Live{Seen: map[string]string{}, Leases: []api.Lease{{Address: "10.1.1.2", Mac: "cc:cc:cc:cc:cc:cc"}}}), []api.AddressUse{
		{Address: "10.1.1.0/24", Kind: "network", Name: "lan", Firewall: &oslo},
		{Address: "10.2.5.0/24", Kind: "network", Name: "lan", Firewall: &oslo},
		{Address: "10.2.6.0/24", Kind: "network", Name: "lan", Firewall: &rome},
		{Address: "192.168.1.0/24", Kind: "network", Name: "x", Firewall: &oslo},
		{Address: "192.168.1.0/24", Kind: "network", Name: "x", Firewall: &rome},
	})
	got := strings.Join(New(c, uses, func(string) bool { return false }).Status().Warnings, "\n")
	for _, want := range []string{
		"both use 10.1.1.0/28",
		"oslo uses 10.2.5.0/24, which belongs to rome",
		"oslo and rome both use 192.168.1.0/24",
		"10.1.1.2 is planned for nas, but the device cc:cc:cc:cc:cc:cc uses it",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "10.2.6.0") {
		t.Errorf("rome may use its own network:\n%s", got)
	}
}
