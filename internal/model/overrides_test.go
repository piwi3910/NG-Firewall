package model

import (
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestOverrideProblems(t *testing.T) {
	allow, block := api.ThreatOverrideActionAllow, api.ThreatOverrideActionBlock
	for name, x := range map[string]struct {
		o   []api.ThreatOverride
		dns bool
		bad int
	}{
		"fine":             {o: []api.ThreatOverride{{Value: "198.51.100.0/24", Action: block}, {Value: "198.51.100.7", Action: allow, Lists: &[]string{"bad"}}}},
		"private":          {o: []api.ThreatOverride{{Value: "192.168.1.0/24", Action: block}}, bad: 1},
		"the whole world":  {o: []api.ThreatOverride{{Value: "0.0.0.0/0", Action: allow}}, bad: 1},
		"a word":           {o: []api.ThreatOverride{{Value: "printer", Action: allow}}, bad: 1},
		"domain, no DNS":   {o: []api.ThreatOverride{{Value: "evil.example", Action: block}}, bad: 1},
		"domain":           {o: []api.ThreatOverride{{Value: "evil.example", Action: block}}, dns: true},
		"domain of a list": {o: []api.ThreatOverride{{Value: "evil.example", Action: allow, Lists: &[]string{"bad"}}}, dns: true, bad: 1},
		"block of a list":  {o: []api.ThreatOverride{{Value: "198.51.100.7", Action: block, Lists: &[]string{"bad"}}}, bad: 1},
		"twice":            {o: []api.ThreatOverride{{Value: "198.51.100.7", Action: block}, {Value: "198.51.100.7/32", Action: allow}}, bad: 1},
		"unknown list":     {o: []api.ThreatOverride{{Value: "198.51.100.7", Action: allow, Lists: &[]string{"none"}}}, bad: 1},
	} {
		v := &checker{c: Config{DnsFilter: &api.DnsFilter{Enabled: &x.dns}}}
		v.threatRules(api.ThreatBlocking{Overrides: &x.o}, map[string]api.Address{"bad": {Name: "bad"}}, nil)
		if len(v.problems) != x.bad {
			t.Errorf("%s: %+v", name, v.problems)
		}
	}
}

func TestOverrideRanges(t *testing.T) {
	now := time.Now()
	past, soon := now.Add(-time.Minute), now.Add(time.Minute)
	c := Config{ThreatBlocking: &api.ThreatBlocking{Enabled: Ptr(true), Lists: &[]string{"bad"}, Overrides: &[]api.ThreatOverride{
		{Value: "192.0.2.1", Action: "block"}, {Value: "192.0.2.3", Action: "block", Until: &past}, {Value: "192.0.2.5", Action: "block", Until: &soon},
		{Value: "192.0.2.7", Action: "allow", Lists: &[]string{"bad"}}, {Value: "192.0.2.9", Action: "allow", Disabled: Ptr(true)}}}}
	if n := len(OverrideRanges(c, ThreatBlocked, now)); n != 2 {
		t.Error(n)
	}
	if n := len(OverrideRanges(c, ThreatBlocked, now.Add(time.Hour))); n != 1 {
		t.Error("an entry does not end", n)
	}
	if len(OverrideRanges(c, ThreatAllowed, now)) != 0 || len(OverrideRanges(c, ThreatAllowedFrom("bad"), now)) != 1 {
		t.Error("an entry for one list counts for all")
	}
}
