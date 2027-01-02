package objects

import (
	"net/netip"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestInterfaceObject(t *testing.T) {
	addresses := func(string) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24"), netip.MustParsePrefix("fe80::1/64"), netip.MustParsePrefix("2001:db8:5::1/64")}, nil
	}
	for host, want := range map[string][]string{"": {"192.168.1.0/24", "2001:db8:5::/64"}, "::10": {"2001:db8:5::10"}} {
		got, err := networks(api.Address{Type: api.AddressTypeInterface, Interfaces: &[]string{"lan0"}, HostPart: model.Ptr(host)}, addresses)
		if err != nil || len(got) != len(want) {
			t.Fatalf("%q: %v %v", host, got, err)
		}
		for n, w := range want {
			if r, _ := ipset.Parse(w); got[n] != r {
				t.Errorf("%q: %v instead of %s", host, got[n], w)
			}
		}
	}
}
