package render

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func withUsers() model.Config {
	c := model.Config{
		Zones:  []api.Zone{{Name: "in", Interfaces: []string{"a0"}}, {Name: "out", Interfaces: []string{"b0"}}},
		Users:  []api.User{{Name: "kid@home"}, {Name: "guest", Disabled: model.Ptr(true)}, {Name: "dad"}},
		Groups: []api.Group{{Name: "children", Members: &[]string{"kid@home", "guest"}}},
		Devices: []api.Device{
			{Name: "tablet", User: model.Ptr("kid@home"), Macs: &[]string{"02-00-00-00-00-0A"}, Addresses: &[]string{"10.9.0.5"}},
			{Name: "old", User: model.Ptr("guest"), Macs: &[]string{"02:00:00:00:00:0b"}, Addresses: &[]string{"10.9.0.6"}},
			{Name: "laptop", User: model.Ptr("dad"), Macs: &[]string{"02:00:00:00:00:0c"}},
		},
		Policies: []api.Policy{
			{Name: "games", From: "in", To: "out", Users: &[]string{"children"}, Action: api.PolicyActionReject},
			{Name: "nobody", From: "in", To: "out", Users: &[]string{"guest"}, Action: api.PolicyActionAllow},
			{Name: "trap", From: "in", To: "out", Users: &[]string{"children"}, Action: api.PolicyActionReject, AddSourceTo: model.Ptr("caught")},
			{Name: "rest", From: "in", To: "out", Action: api.PolicyActionAllow},
		},
	}
	model.Normalize(&c)
	return c
}

func contentsOf(c model.Config, m *identity.Manager) objects.Contents {
	out := objects.Contents{}
	for _, p := range c.Policies {
		out[PolicyUsers(p.Name)] = m.Resolve(c, p)
	}
	return out
}

func part(rules, start string) string {
	i := strings.Index(rules, start)
	if i < 0 {
		return ""
	}
	return rules[i : i+strings.Index(rules[i:], "\n  }")]
}

func TestPoliciesByUser(t *testing.T) {
	c := withUsers()
	m := identity.New(func() {})
	m.Set("vpn", []identity.Entry{
		{Addr: netip.MustParseAddr("10.8.0.2"), User: "kid@home"},
		{Addr: netip.MustParseAddr("10.8.0.3"), User: "dad"},
		{Addr: netip.MustParseAddr("2001:db8::3"), User: "ann@example.com", Groups: []string{"children"}},
	})
	r := Ruleset(c, contentsOf(c, m), nil)
	for start, want := range map[string]string{
		"set um_games":       "{ 02:00:00:00:00:0a }",
		"set u4_games":       "{ 10.8.0.2, 10.9.0.5 }",
		"set u6_games":       "{ 2001:db8::3 }",
		"chain users_games":  "reject",
		"chain policy_rest ": "accept",
		// Only the sources of these users are remembered.
		"chain policy_trap ": "goto users_trap",
		"chain users_trap ":  "goto matched_trap",
		"chain matched_trap": "update @new4_trap { ip saddr }",
	} {
		if p := part(r, start); !strings.Contains(p, want) {
			t.Errorf("%s lacks %s:\n%s", start, want, p)
		}
	}
	// Nobody is known for this policy, so its rules are out of reach.
	for _, set := range []string{"set um_nobody", "set u4_nobody", "set u6_nobody"} {
		if p := part(r, set); p == "" || strings.Contains(p, "elements") {
			t.Errorf("%s should be there and empty: %q", set, p)
		}
	}
	gate := part(r, "chain policy_nobody ")
	for _, l := range strings.Split(gate, "\n")[1:] {
		if !strings.Contains(l, "goto users_nobody") || !strings.Contains(l, "saddr @u") {
			t.Errorf("traffic passes the gate without a user: %q", l)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("checking the rules with nft needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not installed")
	}
	for _, s := range []string{r, r + UpdateSets(c, contentsOf(c, m))} {
		cmd := exec.Command("unshare", "-n", "nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("nft: %v\n%s", err, out)
		}
	}
}
