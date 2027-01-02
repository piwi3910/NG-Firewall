package model

import (
	"reflect"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func planned() Config {
	static, none := api.InterfaceModeStatic, api.InterfaceModeNone
	dhcp := api.AllocationUseDhcp
	c := Config{
		System: api.System{Hostname: "fw"},
		Interfaces: []api.Interface{
			{Name: "eth0", Type: api.InterfaceTypeEthernet, Mode: none},
			{Name: "lan", Type: api.InterfaceTypeEthernet, Mode: static, Addresses: &[]string{"home"}},
			{Name: "srv", Type: api.InterfaceTypeEthernet, Mode: static, Addresses: &[]string{"gate"}},
		},
		Zones: []api.Zone{{Name: "in", Interfaces: []string{"lan"}, Access: &[]api.ZoneAccess{"https"}}},
		Policies: []api.Policy{{Name: "p", From: "in", To: "in", Action: api.PolicyActionAllow,
			Sources: &[]string{"home"}, Destinations: &[]string{"nas"}}},
		Routes: []api.Route{{Destination: "far", Gateway: "10.1.2.9"}},
		Dhcp:   []api.DhcpServer{{Interface: "lan"}},
		Subnets: &[]api.Subnet{
			{Name: "all", Prefix: "10.1.0.0/16"},
			{Name: "home", Prefix: "10.1.1.0/24"},
			{Name: "servers", Prefix: "10.1.2.0/24"},
			{Name: "far", Prefix: "10.1.3.0/24"},
		},
		Allocations: &[]api.Allocation{
			{Name: "pool", Subnet: "home", Address: "10.1.1.100-10.1.1.199", Use: &dhcp},
			{Name: "nas", Subnet: "home", Address: "10.1.1.10", Mac: Ptr("00:11:22:33:44:55")},
			{Name: "gate", Subnet: "servers", Address: "10.1.2.254"},
			{Name: "web", Subnet: "servers", Address: "10.1.2.10"},
		},
	}
	Normalize(&c)
	return c
}

func TestEffective(t *testing.T) {
	c := planned()
	if p := Validate(c); len(p) > 0 {
		t.Fatalf("%+v", p)
	}
	if !reflect.DeepEqual(c, planned()) {
		t.Error("the configuration itself changed")
	}
	e := Effective(c)
	if a := (*e.Interfaces[1].Addresses)[0]; a != "10.1.1.1/24" {
		t.Errorf("lan has %s", a)
	}
	if a := (*e.Interfaces[2].Addresses)[0]; a != "10.1.2.254/24" {
		t.Errorf("srv has %s", a)
	}
	d := e.Dhcp[0]
	if d.Start != "10.1.1.100" || d.End != "10.1.1.199" || len(List(d.Reservations)) != 1 || (*d.Reservations)[0].Address != "10.1.1.10" {
		t.Errorf("dhcp: %+v", d)
	}
	if len(e.Addresses) != 8+len(KnownAddresses()) || len(List(e.Dns.Hosts)) != 3 {
		t.Errorf("%d objects, %d names", len(e.Addresses), len(List(e.Dns.Hosts)))
	}
	if again := Effective(e); !reflect.DeepEqual(again, e) {
		t.Error("a second time changes something")
	}
	c.Subnets, c.Allocations, c.Interfaces, c.Policies, c.Routes = nil, nil, nil, nil, nil
	want := withServices(c)
	want.Addresses = withKnown(want.Addresses)
	if !reflect.DeepEqual(Effective(c), want) {
		t.Error("more than the known services and objects changed without a plan")
	}
}

func TestPlanMistakes(t *testing.T) {
	role := api.CentralRoleClient
	joined := func(c *Config) { c.Central = &api.Central{Role: &role, Name: Ptr("paris")} }
	alloc := func(a api.Allocation) func(*Config) {
		return func(c *Config) { l := append(*c.Allocations, a); c.Allocations = &l }
	}
	subnet := func(s api.Subnet) func(*Config) {
		return func(c *Config) { l := append(*c.Subnets, s); c.Subnets = &l }
	}
	reserved := api.AllocationUseReserved
	for name, x := range map[string]struct {
		path string // empty when it is fine
		do   func(*Config)
	}{
		"no network":             {"subnets x prefix", subnet(api.Subnet{Name: "x", Prefix: "10.1.4.1/24"})},
		"the same network twice": {"subnets x prefix", subnet(api.Subnet{Name: "x", Prefix: "10.1.2.0/24"})},
		"the name of an object": {"subnets x", func(c *Config) {
			subnet(api.Subnet{Name: "x", Prefix: "10.1.4.0/24"})(c)
			c.Addresses = []api.Address{{Name: "x", Type: "static", Values: &[]string{"1.1.1.1"}}}
		}},
		"the name of a subnet":             {"allocations home", alloc(api.Allocation{Name: "home", Subnet: "servers", Address: "10.1.2.11"})},
		"a gateway outside":                {"subnets x gateway", subnet(api.Subnet{Name: "x", Prefix: "10.1.4.0/24", Gateway: Ptr("10.1.5.1")})},
		"one address twice":                {"allocations x address", alloc(api.Allocation{Name: "x", Subnet: "servers", Address: "10.1.2.10"})},
		"a range over a device":            {"allocations web address", alloc(api.Allocation{Name: "x", Subnet: "servers", Address: "10.1.2.8/29", Use: &reserved})},
		"an address of the inner subnet":   {"allocations x address", alloc(api.Allocation{Name: "x", Subnet: "all", Address: "10.1.2.20"})},
		"an address outside":               {"allocations x address", alloc(api.Allocation{Name: "x", Subnet: "servers", Address: "10.1.1.20"})},
		"the address of the firewall":      {"allocations x address", alloc(api.Allocation{Name: "x", Subnet: "servers", Address: "10.1.2.1"})},
		"the broadcast address":            {"allocations x address", alloc(api.Allocation{Name: "x", Subnet: "servers", Address: "10.1.2.255"})},
		"a device in the DHCP range":       {"allocations x address", alloc(api.Allocation{Name: "x", Subnet: "home", Address: "10.1.1.120"})},
		"the same with a hardware address": {"", alloc(api.Allocation{Name: "x", Subnet: "home", Address: "10.1.1.120", Mac: Ptr("00:11:22:33:44:66")})},
		"no such subnet":                   {"allocations x subnet", alloc(api.Allocation{Name: "x", Subnet: "y", Address: "10.1.1.20"})},
		"another device at the DHCP server": {"dhcp lan reservations tv address", func(c *Config) {
			c.Dhcp[0].Reservations = &[]api.Reservation{{Name: "tv", Mac: "00:11:22:33:44:77", Address: "10.1.1.10"}}
		}},
		"DHCP in the network of others": {"dhcp lan start", func(c *Config) { joined(c); (*c.Subnets)[1].Firewalls = &[]string{"rome"} }},
		"DHCP in the block of others":   {"dhcp lan start", func(c *Config) { joined(c); (*c.Subnets)[0].Firewalls = &[]string{"rome"} }},
		"DHCP in our own part":          {"", func(c *Config) { joined(c); (*c.Subnets)[0].Firewalls = &[]string{"paris"} }},
		"a subnet given to two": {"subnets home firewalls", func(c *Config) {
			(*c.Subnets)[0].Firewalls = &[]string{"rome"}
			(*c.Subnets)[1].Firewalls = &[]string{"paris"}
		}},
		"a network in another VRF": {"", subnet(api.Subnet{Name: "x", Prefix: "10.1.2.0/24", Vrf: Ptr("lab")})},
	} {
		c := planned()
		x.do(&c)
		found := x.path == ""
		var all []string
		for _, p := range Validate(c) {
			if len(p.Path) > 0 && p.Path[0] == "central" {
				continue // not a real server
			}
			all = append(all, strings.Join(p.Path, " ")+": "+p.Message)
			found = found || strings.HasPrefix(strings.Join(p.Path, " "), x.path)
		}
		if !found || x.path == "" && len(all) > 0 {
			t.Errorf("%s: %q", name, all)
		}
	}
}
