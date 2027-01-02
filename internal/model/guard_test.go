package model

import (
	"reflect"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestGuard(t *testing.T) {
	block := api.PolicyGuardThenBlock
	n := Ptr(10)
	for name, x := range map[string]struct {
		p    api.Policy
		want string // field with a problem
	}{
		"good":          {api.Policy{Action: "allow", Guard: &api.PolicyGuard{Open: n}}, ""},
		"goes on":       {api.Policy{Action: "continue", Guard: &api.PolicyGuard{Scans: n, Then: &block, Minutes: n}}, ""},
		"refused":       {api.Policy{Action: "deny", Guard: &api.PolicyGuard{Open: n}}, "guard"},
		"app":           {api.Policy{Action: "allow", Apps: &[]string{"youtube"}, Guard: &api.PolicyGuard{Open: n}}, "guard"},
		"nothing":       {api.Policy{Action: "allow", Guard: &api.PolicyGuard{}}, "guard newPerMinute"},
		"minutes alone": {api.Policy{Action: "allow", Guard: &api.PolicyGuard{Open: n, Minutes: n}}, "guard minutes"},
	} {
		v := &checker{c: Config{}}
		v.guard(x.p, func(f ...string) []string { return f })
		got := ""
		if len(v.problems) > 0 {
			got = strings.Join(v.problems[0].Path, " ")
		}
		if got != x.want {
			t.Errorf("%s: problem at %q, not %q", name, got, x.want)
		}
	}
}

func TestGuardsOfRuleSetsAndPools(t *testing.T) {
	c := Config{
		Zones:    []api.Zone{{Name: "in"}, {Name: "out"}},
		RuleSets: &[]api.RuleSet{{Name: "base", Policies: []api.Policy{{Name: "calm", Action: "continue", Guard: &api.PolicyGuard{Open: Ptr(5)}}}}},
		Policies: []api.Policy{
			{Name: "a", From: "in", To: "out", Action: "apply", RuleSet: Ptr("base")},
			{Name: "b", From: "out", To: "in", Action: "apply", RuleSet: Ptr("base")},
			{Name: "off", From: "in", To: "out", Action: "allow", Disabled: Ptr(true), Guard: &api.PolicyGuard{Open: Ptr(5)}},
		},
	}
	e := Effective(c)
	var names []string
	for _, g := range Guards(e) {
		names = append(names, g.Name)
	}
	if !reflect.DeepEqual(names, []string{"a.calm", "b.calm"}) {
		t.Errorf("limits of %v", names)
	}
	if !reflect.DeepEqual(Guards(Effective(e)), Guards(e)) {
		t.Error("a second time gives something else")
	}
}
