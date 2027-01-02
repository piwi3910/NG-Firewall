package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestBastion(t *testing.T) {
	c := model.Config{
		Zones:     []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Addresses: []api.Address{{Name: "office", Type: api.AddressTypeStatic, Values: &[]string{"192.0.2.1"}}},
		Bastion:   &api.Bastion{Enabled: model.Ptr(true), From: &[]string{"outside"}, Sources: &[]string{"office"}},
	}
	runs := func(r Rendered) bool {
		return slices.ContainsFunc(r.Units, func(u Unit) bool { return u.Name == BastionUnit })
	}
	contents := objects.Contents{}
	rules := Ruleset(c, contents, nil)
	for _, want := range []string{`iifname { "wan0" } ip saddr @a4_office tcp dport 2222 accept`, "set a4_office {"} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q in\n%s", want, rules)
		}
	}
	if !runs(Render(c, contents)) {
		t.Error("the bastion does not run")
	}
	c.Bastion.Enabled = nil
	if r := Render(c, contents); runs(r) || r.Files[BastionFile].Content != "" || strings.Contains(Ruleset(c, contents, nil), "2222") {
		t.Error("something is left when it is off")
	}
}
