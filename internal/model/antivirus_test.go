package model_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestAntivirus(t *testing.T) {
	block, yes := api.AntivirusModeBlock, model.Ptr(true)
	for want, change := range map[string]func(*model.Config, *api.Policy){
		"": func(c *model.Config, p *api.Policy) {
			c.Decryption = &api.Decryption{Enabled: yes}
			p.Tls = model.Ptr(api.PolicyTlsOpen) // intrusion prevention is not needed for that
		},
		"policies.p.antivirus: Only traffic that is allowed": func(_ *model.Config, p *api.Policy) { p.Action = api.PolicyActionDeny },
		"policies.p.antivirus: Traffic to the firewall":      func(_ *model.Config, p *api.Policy) { p.To = model.Firewall },
		"policies.p.antivirus: Choose detect or block":       func(_ *model.Config, p *api.Policy) { p.Antivirus = model.Ptr(api.AntivirusMode("x")) },
		"policies.p.antivirus: This goes with the decision": func(_ *model.Config, p *api.Policy) {
			p.Action, p.Log = api.PolicyActionContinue, yes
		},
		"policies.p.antivirus: This does not work with a pool": func(c *model.Config, p *api.Policy) {
			c.ServerPools = &[]api.ServerPool{{Name: "web"}}
			p.SendTo = &api.SendTo{Pool: model.Ptr("web")}
		},
		"policies.p.action: What a rule set is about": func(c *model.Config, p *api.Policy) {
			c.RuleSets = &[]api.RuleSet{{Name: "set"}}
			p.Action, p.RuleSet = api.PolicyActionApply, model.Ptr("set")
		},
		"antivirus.maxSize: Choose a size":                  func(c *model.Config, _ *api.Policy) { c.Antivirus.MaxSize = model.Ptr(0) },
		"antivirus.exceptHosts: \"a b\" is not a host name": func(c *model.Config, _ *api.Policy) { c.Antivirus.ExceptHosts = &[]string{"a b"} },
		"antivirus.ports: Port 443 is for encrypted":        func(c *model.Config, _ *api.Policy) { c.Antivirus.Ports = &[]string{"80", "400-500"} },
		"antivirus.ports: Port 80 is listed twice":          func(c *model.Config, _ *api.Policy) { c.Antivirus.Ports = &[]string{"80", "80"} },
	} {
		c := engine.FirstConfig([]string{"eth0", "eth1"})
		c.Antivirus = &api.Antivirus{Enabled: yes}
		p := api.Policy{Name: "p", From: c.Zones[0].Name, To: c.Zones[1].Name, Action: api.PolicyActionAllow, Antivirus: &block}
		change(&c, &p)
		c.Policies = append(c.Policies, p)
		if got := problems(c); want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}
