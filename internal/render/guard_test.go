package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func guardConfig() model.Config {
	yes := model.Ptr(true)
	then := api.PolicyGuardThenBlock
	limits := &api.PolicyGuard{NewPerMinute: model.Ptr(60), Open: model.Ptr(50), Scans: model.Ptr(20), Then: &then, Minutes: model.Ptr(5)}
	return model.Effective(model.Config{
		Interfaces: []api.Interface{
			{Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}},
			{Name: "wan0", Type: "ethernet", Mode: "dhcp"},
		},
		Zones:       []api.Zone{{Name: "lan", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}}, {Name: "net", Interfaces: []string{"wan0"}}},
		SourceNat:   []api.SourceNat{{Name: "out", To: "net"}},
		Services:    []api.Service{{Name: "web", Protocol: "tcp", Ports: &[]string{"443"}}},
		ServerPools: &[]api.ServerPool{{Name: "shop", Servers: []api.PublishedServer{{Name: "one", Address: "192.0.2.10", Port: 443}}}},
		Policies: []api.Policy{
			{Name: "watch", From: "net", Action: "continue", Guard: limits},
			{Name: "out", From: "lan", To: "net", Action: "allow", Guard: &api.PolicyGuard{NewPerMinute: model.Ptr(600)}},
			{Name: "site", From: "net", Action: "allow", Services: &[]string{"web"}, SendTo: &api.SendTo{Pool: model.Ptr("shop")}, Guard: &api.PolicyGuard{Open: model.Ptr(9)}},
		},
		System: api.System{IdentifyApps: yes},
	})
}

func TestGuards(t *testing.T) {
	rules := Ruleset(guardConfig(), objects.Contents{}, nil)
	for _, want := range []string{
		"update @rate4_watch { ip saddr limit rate over 60/minute burst 60 packets } goto over_new_watch",
		`iifname { "wan0" } update @rate6_watch { ip6 saddr and ffff:ffff:ffff:ffff:: limit`,
		`iifname != { "wan0" } update @rate6_watch { ip6 saddr limit`,
		"add @open4_watch { ip saddr ct count over 50 } goto over_open_watch",
		"!= @seen4_watch add @seen4_watch",
		`log prefix "G watch scan"`,
		"held4_watch { type ipv4_addr; flags dynamic,timeout; timeout 300s;",
		`iifname { "wan0" } ip saddr @held4_watch drop`,
		`iifname { "lan0" } tcp dport 4443 fib daddr type local accept`,
		"tcp dport 443 jump guard_site",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(rules, "@held4_out") {
		t.Error("a policy that only limits blocks somebody")
	}
	// The app is found with later packets, which are not counted.
	guarded := rules[strings.Index(rules, "chain guarded_out {"):]
	if guarded = guarded[:strings.Index(guarded, "}")]; strings.Index(guarded, "jump guard_out") > strings.Index(guarded, "goto app_out") || !strings.Contains(guarded, "goto app_out") {
		t.Errorf("the limit does not come first: %s", guarded)
	}
	if t.Failed() {
		t.Log(rules)
	}
}
