package cluster

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestRulesBetweenMembers(t *testing.T) {
	c := clustered()
	c.SourceNat = append(c.SourceNat, api.SourceNat{Name: "guests", From: model.Ptr("guest"), To: "outside", Address: model.Ptr("203.0.113.2")})
	r := render.Render(c, objects.Contents{})
	rules := r.Ruleset(nil)
	for _, w := range []string{
		`"guest" . "a0" : jump from_guest_to_outside, "guest" . "ngc1" : jump from_guest_to_outside`,
		`iifname . oifname { "ngc1" . "a0", "ngc2" . "b0", "ngc4" . "guest" } accept`,
		// Behind the other member, only the sender tells the zone.
		`iifname { "ngc1" } ip saddr { 10.0.0.0/8, 192.168.20.0/24 } oifname { "a0" } meta nfproto ipv4 snat ip to 203.0.113.2`,
		`iifname "c0" ip saddr 169.254.77.0/30 tcp dport { 22, 8445 } accept`,
	} {
		if !strings.Contains(rules, w) {
			t.Errorf("%s is not in\n%s", w, rules)
		}
	}
	if s := r.Ruleset([]string{"a0", "b0"}); !strings.Contains(s, `iifname != "ngc*" oifname != "ngc*" ct state established`) {
		t.Error("the fast path gets what crosses the cable")
	}
	// Without a cluster none of this is there.
	c.Cluster = nil
	alone := render.Render(c, objects.Contents{})
	if s := alone.Ruleset(nil); strings.Contains(s, "ngc") || strings.Contains(s, "169.254") || alone.Files[render.ClusterFile].Content != "" {
		t.Error("a single firewall has rules for a cluster")
	}
	const n = render.NetworkDir + "/" + render.FilePrefix + "b0.network"
	if !strings.Contains(alone.Files[n].Content, "Address=192.168.1.1/24") || strings.Contains(r.Files[n].Content, "Address=") {
		t.Error("the wrong service places the addresses")
	}
	for name, s := range map[string]string{"cluster": rules, "alone": alone.Ruleset(nil)} {
		checkRules(t, name, s)
	}
}

func TestClusterChecks(t *testing.T) {
	for want, change := range map[string]func(c *model.Config){
		"cluster link: Take b0":         func(c *model.Config) { c.Cluster.Link = model.Ptr("b0") },
		"cluster link: guest uses b0":   func(c *model.Config) { c.Cluster.Link = model.Ptr("b0") },
		"members two interfaces: \"x\"": func(c *model.Config) { (*c.Cluster.Members)[1].Interfaces = &[]string{"x"} },
		"members two interfaces: one":   func(c *model.Config) { (*c.Cluster.Members)[0].Interfaces = &[]string{"guest"} },
		"members two addresses: No":     func(c *model.Config) { (*c.Cluster.Members)[1].Addresses = &[]string{"203.0.113.9/24"} },
		"members two key: one has":      func(c *model.Config) { (*c.Cluster.Members)[1].Key = &key },
		"secret: Make a cluster":        func(c *model.Config) { c.Cluster.Secret = nil },
		"members two: With SD-WAN, one": func(c *model.Config) {
			c.Sdwan = &api.Sdwan{Lines: &[]api.SdwanLine{{Name: "a", Interface: "b0"}}}
		},
		"members two: With a mobile con": func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "lte0", Type: "mobile", Mode: "none"})
		},
		"interfaces ngc9: Names that st": func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "ngc9", Type: "ethernet", Mode: "none"})
		},
	} {
		c := clustered()
		change(&c)
		var got []string
		for _, p := range model.Validate(c) {
			got = append(got, strings.Join(p.Path, " ")+": "+p.Message)
		}
		if !strings.Contains(strings.Join(got, "\n"), want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
}

// checkRules lets nftables read the rules, where it is allowed to.
func checkRules(t *testing.T, name, rules string) {
	t.Helper()
	if exec.Command("unshare", "-n", "nft", "list", "ruleset").Run() != nil {
		t.Log("nftables is not available, so it did not check the rules")
		return
	}
	cmd := exec.Command("unshare", "-n", "nft", "-c", "-f", "-")
	// Not every kernel has queues.
	cmd.Stdin = strings.NewReader(regexp.MustCompile(`queue flags bypass to [0-9]+`).ReplaceAllString(rules, "accept"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%s: %s", name, out)
	}
}
