package model

import (
	"slices"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func inside() Config {
	c := Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "dhcp"}, {Name: "wan0", Type: "ethernet", Mode: "dhcp"}},
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "internet", Interfaces: []string{"wan0"}}},
		Addresses:  []api.Address{{Name: "nas", Type: api.AddressTypeStatic, Values: &[]string{"192.0.2.5"}}},
		SourceNat:  []api.SourceNat{{Name: "out", To: "internet"}},
	}
	return c
}

func quarantineProblems(c Config) []api.Problem {
	return slices.DeleteFunc(Validate(c), func(p api.Problem) bool { return len(p.Path) == 0 || p.Path[0] != "quarantine" })
}

// Settings from before there were rules go on in the same way.
func TestEarlierQuarantine(t *testing.T) {
	c := inside()
	c.Quarantine = &api.Quarantine{Enabled: Ptr(true), Zones: &[]string{"inside"}, Reasons: &[]api.QuarantineReasons{"attack", "decoy"},
		Severity: Ptr(api.QuarantineSeverity("critical")), Exceptions: &[]string{"nas"}}
	before := Clone(c)
	StartQuarantine(before, &c, "ann", "02:00:00:00:00:01", time.Now())
	Modernize(&c)
	q := *c.Quarantine
	if q.Reasons != nil || q.Severity != nil || q.Exceptions != nil || q.Notice != nil || len(List(q.Rules)) != 1 || len(List(q.Overrides)) != 1 {
		t.Fatalf("%+v", q)
	}
	r, o := List(q.Rules)[0], List(q.Overrides)[0]
	if r.Action != api.QuarantineActionIsolate || len(r.Triggers) != 2 || *r.Severity != api.QuarantineRuleSeverityCritical ||
		o.Action != api.QuarantineOverrideActionExempt || !slices.Equal(o.Devices, []string{"nas"}) {
		t.Errorf("%+v %+v", r, o)
	}
	if p := quarantineProblems(c); len(p) != 0 {
		t.Errorf("%+v", p)
	}
	// Without reasons only attacks counted.
	c = inside()
	c.Quarantine = &api.Quarantine{Enabled: Ptr(true)}
	Modernize(&c)
	if l := List(c.Quarantine.Rules); len(l) != 1 || !slices.Equal(l[0].Triggers, []api.QuarantineTrigger{"attack"}) {
		t.Errorf("%+v", l)
	}
}

func TestStartQuarantine(t *testing.T) {
	before := inside()
	c := Clone(before)
	c.Quarantine = &api.Quarantine{Enabled: Ptr(true)}
	now := time.Now()
	StartQuarantine(before, &c, "ann", "02:00:00:00:00:01", now)
	q := *c.Quarantine
	if len(List(q.Rules)) != len(StarterRules()) || !slices.Equal(List(q.Zones), []string{"inside"}) || !Bool(q.Notice) {
		t.Fatalf("%+v", q)
	}
	o := List(q.Overrides)
	if len(o) != 1 || Str(o[0].By) != "ann" || o[0].Added == nil {
		t.Errorf("%+v", o)
	}
	if p := quarantineProblems(c); len(p) != 0 {
		t.Errorf("%+v", p)
	}
	// Somebody who deletes all rules does not get them back.
	next := Clone(c)
	next.Quarantine.Rules = &[]api.QuarantineRule{}
	StartQuarantine(c, &next, "bob", "", now)
	Modernize(&next)
	if len(List(next.Quarantine.Rules)) != 0 || Str(List(next.Quarantine.Overrides)[0].By) != "ann" {
		t.Errorf("%+v", *next.Quarantine)
	}
	off := Clone(next)
	off.Quarantine.Enabled = nil
	StartQuarantine(off, &next, "bob", "", now)
	if len(List(next.Quarantine.Rules)) != 0 {
		t.Error("rules come back after turning it off and on")
	}
}

func TestQuarantineProblems(t *testing.T) {
	c := inside()
	c.Quarantine = &api.Quarantine{Enabled: Ptr(true), Zones: &[]string{"inside"},
		Rules:     &[]api.QuarantineRule{{Name: "a", Action: "isolate", Triggers: []api.QuarantineTrigger{"attack", "attack"}}, {Name: "b", Action: "burn"}},
		Overrides: &[]api.QuarantineOverride{{Name: "x", Action: "exempt", Devices: []string{"nobody"}, Rules: &[]string{"gone"}}}}
	got := map[string]bool{}
	for _, p := range quarantineProblems(c) {
		got[p.Path[len(p.Path)-1]] = true
	}
	for _, want := range []string{"triggers", "action", "devices", "rules"} {
		if !got[want] {
			t.Errorf("nothing about %s in %v", want, got)
		}
	}
}
