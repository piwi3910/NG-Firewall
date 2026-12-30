package dslite

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// kernel plays the part of ip.
type kernel struct {
	local string
	links string
	did   []string
}

func (k *kernel) run(_ context.Context, args ...string) ([]byte, error) {
	s := strings.Join(args, " ")
	switch {
	case strings.Contains(s, "route get"):
		if k.local == "" {
			return nil, errors.New("unreachable")
		}
		return []byte(`[{"dst":"2001:db8:a::1","dev":"wan0","prefsrc":"` + k.local + `"}]`), nil
	case s == "-j link show dev wan0":
		return []byte(`[{"ifname":"wan0","mtu":1492}]`), nil
	case s == "-j -d link show type ip6tnl":
		return []byte(k.links), nil
	}
	k.did = append(k.did, s)
	return nil, nil
}

func (k *kernel) took() string {
	s := strings.Join(k.did, "\n")
	k.did = nil
	return s
}

func TestTunnelFollowsBothEnds(t *testing.T) {
	c := model.Config{Interfaces: []api.Interface{{Name: "four", Type: api.InterfaceTypeDslite, Tunnel: &api.Tunnel{Remote: model.Ptr("aftr.example.net")}}}}
	k := &kernel{}
	answer, lookupErr := []netip.Addr{netip.MustParseAddr("2001:db8:a::1")}, error(nil)
	m := New(func() model.Config { return c })
	m.run = k.run
	m.resolve = func(context.Context, string) ([]netip.Addr, error) { return answer, lookupErr }
	step := func(want ...string) {
		t.Helper()
		m.step(context.Background())
		got := k.took()
		for _, w := range want {
			if no, ok := strings.CutPrefix(w, "not "); strings.Contains(got, no) == ok {
				t.Errorf("%s in\n%s", w, got)
			}
		}
	}
	step("not tunnel") // no IPv6 yet
	k.local = "fe80::5"
	step("not tunnel")
	k.local = "2001:db8:1::5"
	step("-6 tunnel add four mode ipip6 remote 2001:db8:a::1 local 2001:db8:1::5", "link set four mtu 1452 up", "default dev four metric 2048")
	k.links = `[{"ifname":"ip6tnl0"},{"ifname":"four","mtu":1452,"flags":["POINTOPOINT","UP"],"linkinfo":{"info_data":{"remote":"2001:db8:a::1","local":"2001:db8:1::5"}}}]`
	step("not tunnel")
	// The provider gives another address, while its DNS server is away.
	k.local, lookupErr = "2001:db8:2::5", errors.New("no answer")
	m.asked = m.asked.Add(-2 * lookup)
	step("-6 tunnel change four mode ipip6 remote 2001:db8:a::1 local 2001:db8:2::5")
	c.Interfaces = nil
	step("link del four")
	step("not link")
}
