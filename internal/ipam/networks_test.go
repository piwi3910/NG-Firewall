package ipam

import (
	"net/netip"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestNetworks(t *testing.T) {
	c := config()
	static, dhcp := api.InterfaceModeStatic, api.InterfaceModeDhcp
	c.Interfaces = append(c.Interfaces,
		api.Interface{Name: "iot", Type: api.InterfaceTypeEthernet, Mode: static, Addresses: &[]string{"192.168.14.1/24", "fd00:9::1/64"}},
		api.Interface{Name: "small", Type: api.InterfaceTypeEthernet, Mode: static, Addresses: &[]string{"10.3.0.9/29", "10.3.0.20/32"}},
		api.Interface{Name: "wan", Type: api.InterfaceTypeEthernet, Mode: dhcp},
		api.Interface{Name: "behind", Type: api.InterfaceTypeEthernet, Mode: dhcp},
	)
	// Planned in the block around it, which has no subnet for the network itself.
	c.Allocations = model.Ptr(append(*c.Allocations, api.Allocation{Name: "printer", Subnet: "all", Address: "10.3.0.10"}))
	c = model.Effective(c)
	live := func(name string) []netip.Prefix {
		if name == "behind" {
			return []netip.Prefix{netip.MustParsePrefix("192.168.10.2/24")}
		}
		return []netip.Prefix{netip.MustParsePrefix("198.51.100.7/24"), netip.MustParsePrefix("fe80::1/64")}
	}
	own, learned := WithNetworks(c, live)
	uses := Join(Own(c, Live{Seen: map[string]string{"192.168.14.2": "00:11:22:33:44:66"}}))
	byPrefix := map[string]api.KnownNetwork{}
	var order []string
	for _, n := range New(own, uses, func(string) bool { return false }).Networks(learned) {
		byPrefix[n.Prefix] = n
		order = append(order, n.Prefix)
		for _, u := range n.Uses {
			if u.Name == "" || u.Name[0] == 0 {
				t.Errorf("%s shows a name that is not for people: %+v", n.Prefix, u)
			}
		}
	}
	if len(order) != 9 || order[0] != "10.1.1.0/28" {
		t.Error(order)
	}
	for prefix, want := range map[string]struct {
		iface, subnet, free, start, end, planned string
	}{
		"10.1.1.0/28":     {"lan", "home", "10.1.1.3", "10.1.1.8", "10.1.1.11", "pool"},
		"192.168.14.0/24": {"iot", "", "192.168.14.3", "192.168.14.100", "192.168.14.199", ""},
		"fd00:9::/64":     {"iot", "", "fd00:9::2", "", "", ""},
		"10.3.0.8/29":     {"small", "", "10.3.0.11", "10.3.0.11", "10.3.0.14", ""},
		"198.51.100.0/24": {iface: "wan"},
		"192.168.10.0/24": {iface: "behind", free: "192.168.10.1"}, // whoever is there is asked first
		"10.0.0.0/8":      {subnet: "all"},
	} {
		n, ok := byPrefix[prefix]
		r := api.KnownRange{}
		if n.Dhcp != nil {
			r = *n.Dhcp
		}
		if !ok || model.Str(n.Interface) != want.iface || model.Str(n.Subnet) != want.subnet || model.Str(n.Free) != want.free || r.Start != want.start || r.End != want.end || model.Str(r.Planned) != want.planned {
			t.Errorf("%s: %+v %+v", prefix, n, r)
		}
		if n.Learned != (prefix == "198.51.100.0/24" || prefix == "192.168.10.0/24") {
			t.Errorf("%s: learned is %v", prefix, n.Learned)
		}
	}
}
