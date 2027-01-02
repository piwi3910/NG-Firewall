package model

import (
	"net/netip"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// The numbers are those of the examples in the standards.
func TestProviderRules(t *testing.T) {
	six := api.Interface{Type: api.InterfaceTypeN6rd, ProviderRule: &api.ProviderRule{Ipv6Prefix: Ptr("2001:db8::/32"), Ipv4Prefix: Ptr("10.0.0.0/8")}}
	if p, ok := SixRdPrefix(six, netip.MustParseAddr("10.100.100.1")); !ok || p.String() != "2001:db8:6464:100::/56" {
		t.Error(p, ok)
	}
	if p, ok := SixRdPrefix(six, netip.MustParseAddr("192.0.2.1")); ok {
		t.Error("an address of somebody else gives", p)
	}

	r := api.ProviderRule{Ipv6Prefix: Ptr("2001:db8::/40"), Ipv4Prefix: Ptr("192.0.2.0/24"), EaLength: Ptr(16)}
	m, ok := Map(api.Interface{ProviderRule: &r}, netip.MustParseAddr("2001:db8:12:3405::7"))
	if !ok || m.IPv4.String() != "192.0.2.18" || m.IPv6.String() != "2001:db8:12:3400:0:c000:212:34" || len(m.Ports) != 63 {
		t.Fatalf("%+v %v", m, ok)
	}
	if m.Ports[0] != [2]uint16{1232, 1235} || m.Ports[1] != [2]uint16{2256, 2259} || m.Ports[62] != [2]uint16{64720, 64723} {
		t.Error(m.Ports)
	}
	r.DraftAddress = Ptr(true)
	if m, _ := Map(api.Interface{ProviderRule: &r}, netip.MustParseAddr("2001:db8:12:3405::7")); m.IPv6.String() != "2001:db8:12:3400:c0:2:1200:3400" {
		t.Error(m.IPv6)
	}
	whole := api.ProviderRule{Ipv6Prefix: Ptr("2001:db8:12:3400::/56"), Ipv4Prefix: Ptr("192.0.2.18/32"), EaLength: Ptr(0)}
	if m, ok := Map(api.Interface{ProviderRule: &whole}, netip.MustParseAddr("2001:db8:12:3401::1")); !ok || len(m.Ports) != 0 || m.IPv4.String() != "192.0.2.18" {
		t.Errorf("%+v", m)
	}
}
