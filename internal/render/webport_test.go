package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestWebPortRules(t *testing.T) {
	c := model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.168.1.1/24"}}, {Name: "wan0", Type: "ethernet", Mode: "dhcp"}, {Name: "dmz0", Type: "ethernet", Mode: "none"}},
		Zones: []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}},
			{Name: "outside", Interfaces: []string{"wan0"}}, {Name: "dmz", Interfaces: []string{"dmz0"}}},
		Policies: []api.Policy{{Name: "admins", From: "outside", To: model.Firewall, Action: "allow", Services: &[]string{"https"}}},
	}
	rules := Ruleset(model.Effective(c), objects.Contents{}, nil)
	has(t, rules, rules, "tcp dport { 4443, 28100, 28012 } accept", `iifname { "lan0" } fib daddr type local tcp dport 443 redirect to :28100`,
		`iifname { "wan0" } fib daddr type local tcp dport 443 redirect to :28100`, "ip daddr 127.0.0.1 tcp dport 443 redirect to :28100")
	has(t, rules, part(rules, "chain policy_admins"), "4443", "28100")
	if strings.Contains(rules, `{ "dmz0" } fib daddr type local tcp dport 443`) {
		t.Error("a zone without access is redirected")
	}

	c.System.WebPort = model.Ptr(443)
	rules = Ruleset(model.Effective(c), objects.Contents{}, nil)
	has(t, rules, rules, "tcp dport { 443, 28012 } accept")
	if strings.Contains(rules, "28100") {
		t.Error("nothing to redirect")
	}
}
