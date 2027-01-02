package carrier

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// kernel plays the part of ip.
type kernel struct {
	local string
	links string
	rules string
	did   []string
}

func (k *kernel) run(_ context.Context, input, name string, args ...string) ([]byte, error) {
	s := strings.Join(args, " ")
	switch {
	case name == "nft":
		if input != "" {
			k.rules = input
		}
		return []byte(k.rules), nil
	case strings.Contains(s, "address show scope global"):
		return []byte(`[{"addr_info":[{"local":"` + k.local + `","prefixlen":64}]}]`), nil
	case strings.Contains(s, "address show"):
		return nil, nil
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
	m := New(func() model.Config { return c }, false, filepath.Join(t.TempDir(), "conf"))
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
	if m.Problems()["four"] == "" {
		t.Error("nobody hears why it does not work")
	}
	k.local = "fe80::5"
	step("not tunnel")
	k.local = "2001:db8:1::5"
	step("-6 tunnel add four mode ipip6 remote 2001:db8:a::1 local 2001:db8:1::5", "link set four mtu 1452 up", "default dev four metric 2048")
	k.links = `[{"ifname":"ip6tnl0"},{"ifname":"four","mtu":1452,"flags":["POINTOPOINT","UP"],"linkinfo":{"info_data":{"remote":"2001:db8:a::1","local":"2001:db8:1::5"}}}]`
	step("not tunnel")
	if p := m.Problems(); len(p) > 0 {
		t.Errorf("it works, but has the problem %v", p)
	}
	// The provider gives another address, while its DNS server is away.
	k.local, lookupErr = "2001:db8:2::5", errors.New("no answer")
	m.links["four"].asked = time.Now().Add(-2 * lookup)
	step("-6 tunnel change four mode ipip6 remote 2001:db8:a::1 local 2001:db8:2::5")
	c.Interfaces = nil
	step("link del four")
	step("not link")
}

func rule() *api.ProviderRule {
	return &api.ProviderRule{Ipv6Prefix: model.Ptr("2001:db8::/40"), Ipv4Prefix: model.Ptr("192.0.2.0/24"), EaLength: model.Ptr(16)}
}

func TestSharedAddress(t *testing.T) {
	i := api.Interface{Name: "four", Type: api.InterfaceTypeMapE, Tunnel: &api.Tunnel{Remote: model.Ptr("2001:db8:ffff::1")}, ProviderRule: rule()}
	k := &kernel{local: "2001:db8:12:3405::7"}
	file := filepath.Join(t.TempDir(), "conf")
	m := New(func() model.Config { return model.Config{Interfaces: []api.Interface{i}} }, false, file)
	m.run = k.run
	want := func(ws ...string) {
		t.Helper()
		m.step(context.Background())
		got := k.took() + k.rules
		for _, w := range ws {
			if !strings.Contains(got, w) {
				t.Errorf("%s is missing in\n%s", w, got)
			}
		}
	}
	want("address replace 2001:db8:12:3400:0:c000:212:34/128 dev wan0 preferred_lft 0",
		"local 2001:db8:12:3400:0:c000:212:34", "address replace 192.0.2.18/32 dev four",
		"snat to 192.0.2.18:1232-1235", "mod 63 vmap")
	loads(t, k.rules)

	i.Type, i.Tunnel = api.InterfaceTypeMapT, &api.Tunnel{Remote: model.Ptr("2001:db8:ffff::/64")}
	k.rules = ""
	want("link del four", "address del 2001:db8:12:3400:0:c000:212:34/128 dev wan0", "route replace 2001:db8:12:3400:0:c000:212:34/128 dev four", "snat to 192.0.2.18:1232-1235")
	conf, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(conf), "prefix 2001:db8:ffff::/64\nmap 192.0.2.18 2001:db8:12:3400:0:c000:212:34\n") {
		t.Errorf("%s %v", conf, err)
	}
}

func TestSixRd(t *testing.T) {
	c := model.Config{Interfaces: []api.Interface{
		{Name: "six", Type: api.InterfaceTypeN6rd, Tunnel: &api.Tunnel{Remote: model.Ptr("10.0.0.1")}, ProviderRule: &api.ProviderRule{Ipv6Prefix: model.Ptr("2001:db8::/32"), Ipv4Prefix: model.Ptr("10.0.0.0/8")}},
		{Name: "lan", PrefixFrom: model.Ptr("six"), PrefixId: model.Ptr(3)}}}
	k := &kernel{local: "10.100.100.1"}
	m := New(func() model.Config { return c }, false, "")
	m.run = k.run
	m.step(context.Background())
	got := k.took()
	for _, w := range []string{"tunnel add six mode sit local 10.100.100.1", "6rd-prefix 2001:db8::/32 6rd-relay_prefix 10.0.0.0/8", "default via ::10.0.0.1 dev six", "unreachable 2001:db8:6464:100::/56", "address replace 2001:db8:6464:103::1/64 dev lan"} {
		if !strings.Contains(got, w) {
			t.Errorf("%s is missing in\n%s", w, got)
		}
	}
	k.local = "10.100.101.1"
	m.step(context.Background())
	if got := k.took(); !strings.Contains(got, "address del 2001:db8:6464:103::1/64 dev lan") || !strings.Contains(got, "address replace 2001:db8:6465:103::1/64 dev lan") {
		t.Error(got)
	}
}

func loads(t *testing.T, rules string) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Log("the rules were not loaded, which needs root")
		return
	}
	cmd := exec.Command("unshare", "-n", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("nft: %v\n%.2000s", err, out)
	}
}
