package render

import (
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func threatConfig() (model.Config, objects.Contents) {
	c := model.Config{
		System: api.System{Hostname: "fw"},
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet"}, {Name: "wan0", Type: "ethernet"}, {Name: "wan35", Type: "vlan", Parent: model.Ptr("wan0")},
			{Name: "dsl", Type: "pppoe", Parent: model.Ptr("wan35")}},
		Zones:     []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"dsl"}}},
		Addresses: []api.Address{{Name: "bad", Type: "feed"}, {Name: "worse", Type: "dynamic"}, {Name: "friends", Type: "static"}},
		ThreatBlocking: &api.ThreatBlocking{Enabled: model.Ptr(true), Zones: &[]string{"outside"}, Lists: &[]string{"bad", "worse"},
			Exceptions: &[]string{"friends"}},
	}
	model.Normalize(&c)
	in := func(l ...string) (out []ipset.Range) {
		for _, s := range l {
			r, _ := ipset.Parse(s)
			out = append(out, r)
		}
		return ipset.Merge(out)
	}
	return c, objects.Contents{"bad": in("198.51.100.0/24", "10.0.0.0/8", "2001:db8:bad::/48"), "worse": in("198.51.100.9", "203.0.113.9"), "friends": in("198.51.100.7")}
}

func TestThreatRules(t *testing.T) {
	c, contents := threatConfig()
	rules := Ruleset(c, contents, nil)
	for _, want := range []string{"set a4_bad {", "set a6_friends {", `iifname { "dsl" } ip saddr @a4_bad goto threat_in_bad`, "ip6 daddr @a6_worse goto threat_out_worse"} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing: %s", want)
		}
	}
	first := func(s string) int { return strings.Index(rules, s) }
	if first("saddr @a4_friends accept") > first("saddr @a4_bad goto") {
		t.Error("exceptions come too late")
	}
	c.ThreatBlocking.Enabled = nil
	if off := Ruleset(c, contents, nil); strings.Contains(off, "threat") || strings.Contains(off, "a4_bad") {
		t.Error("it leaves something behind when it is off")
	}
	if _, err := exec.LookPath("nft"); err != nil || os.Geteuid() != 0 {
		t.Skip("checking the rules needs nft and root")
	}
	cmd := exec.Command("unshare", "-n", "nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("nft: %v\n%s", err, out)
	}
}

func TestFindThreat(t *testing.T) {
	c, contents := threatConfig()
	for _, x := range []struct{ in, src, dst, list string }{
		{"dsl", "198.51.100.1", "192.0.2.1", "bad"},
		{"dsl", "198.51.100.7", "192.0.2.1", ""},          // an exception
		{"dsl", "10.0.0.1", "192.0.2.1", ""},              // private
		{"dsl", "192.0.2.1", "198.51.100.1", ""},          // our own address may be on a list
		{"lan0", "192.168.1.5", "203.0.113.9", "worse"},   // the second list
		{"lan0", "192.168.1.5", "198.51.100.9", "bad"},    // on both
		{"lan0", "198.51.100.1", "192.0.2.1", ""},         // inside only the destination counts
		{"lan0", "2001:db8::1", "2001:db8:bad::1", "bad"}, // IPv6
		{"lan0", "192.168.1.5", "10.0.0.9", ""},           // private
		{"lan0", "192.168.1.5", "198.51.101.0", ""},       // next to a listed network
	} {
		got, ok := FindThreat(c, contents, x.in, netip.MustParseAddr(x.src), netip.MustParseAddr(x.dst))
		if ok != (x.list != "") || got.List != x.list {
			t.Errorf("%+v: %+v", x, got)
		}
	}
}

func TestEarlyPorts(t *testing.T) {
	for name, x := range map[string]struct {
		change func(*model.Config)
		want   []string
	}{
		"PPPoE in a VLAN": {func(*model.Config) {}, []string{"wan0"}},
		"inside on the same cable": {func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "v7", Type: "vlan", Parent: model.Ptr("wan0")})
			c.Zones[0].Interfaces = append(c.Zones[0].Interfaces, "v7")
		}, nil},
		"in a bridge": {func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "br", Type: "bridge", Members: &[]string{"wan0"}})
		}, nil},
		"switched off on the port": {func(c *model.Config) {
			for n := range c.Interfaces {
				if c.Interfaces[n].Name == "wan0" {
					c.Interfaces[n].Xdp = model.Ptr(api.InterfaceXdpOff)
				}
			}
		}, nil},
		"switched off for all": {func(c *model.Config) { c.ThreatBlocking.EarlyDrop = model.Ptr(api.ThreatBlockingEarlyDropOff) }, nil},
		"a second line": {func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "wan1", Type: "ethernet"})
			c.Zones[1].Interfaces = append(c.Zones[1].Interfaces, "wan1")
		}, []string{"wan0", "wan1"}},
	} {
		c, _ := threatConfig()
		x.change(&c)
		if got := EarlyPorts(c); !slices.Equal(got, x.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}
