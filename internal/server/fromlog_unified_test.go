package server

import (
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestRuleFromTheLogAmongPoliciesThatDoMore(t *testing.T) {
	evening := &[]string{"evening"}
	c := model.Config{
		Zones: []api.Zone{{Name: "inside"}, {Name: "outside"}},
		Policies: []api.Policy{
			{Name: "look", From: "inside", To: "outside", Action: api.PolicyActionContinue, Log: model.Ptr(true)},
			{Name: "late", From: "inside", To: "outside", Action: api.PolicyActionReject, During: evening, Apps: &[]string{"youtube"}, Description: model.Ptr(fromLog)},
			{Name: "all", From: "inside", To: "outside", Action: api.PolicyActionAllow},
		},
		RuleSets: &[]api.RuleSet{{Name: "base", Policies: []api.Policy{{Name: "web", Action: api.PolicyActionAllow, Apps: &[]string{"web"}}}}},
	}
	m := &ruleMaker{rule: api.TrafficRule{Action: api.TrafficRuleActionBlock, From: "inside", To: "outside", Site: model.Ptr("shop.example.com")}}
	if err := m.change(&c); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range c.Policies {
		names = append(names, p.Name)
	}
	// Below what only logs, above what decides, and not into one with hours.
	if !m.made || !slices.Equal(names, []string{"look", m.policy, "late", "all"}) {
		t.Errorf("made %v: %v", m.made, names)
	}
	// The new app takes the website from "web", also where a rule set names that.
	if l := model.List((*c.RuleSets)[0].Policies[0].Apps); len(l) != 2 {
		t.Errorf("apps in the rule set: %v", l)
	}
}

func TestRuleForHoneypotSenders(t *testing.T) {
	c := model.Config{
		Zones:    []api.Zone{{Name: "inside"}, {Name: "outside"}},
		Policies: []api.Policy{{Name: "all", From: "inside", To: "outside", Action: api.PolicyActionAllow}},
	}
	r := api.TrafficRule{Action: api.TrafficRuleActionBlock, From: "inside", To: "outside", Honeypot: model.Ptr(true)}
	for range 2 {
		m := &ruleMaker{rule: r}
		if err := m.change(&c); err != nil {
			t.Fatal(err)
		}
	}
	// Once more neither makes another object nor another policy.
	if len(c.Addresses) != 1 || c.Addresses[0].Type != api.AddressTypeHoneypot || len(c.Policies) != 2 {
		t.Fatalf("%+v %+v", c.Addresses, c.Policies)
	}
	if p := c.Policies[0]; p.Action != api.PolicyActionReject || !slices.Equal(model.List(p.Sources), []string{c.Addresses[0].Name}) || p.Destinations != nil {
		t.Errorf("%+v", p)
	}
	r.Device = model.Ptr("192.0.2.9")
	if (&ruleMaker{rule: r}).change(&c) == nil {
		t.Error("it takes both a device and the honeypot")
	}
}
