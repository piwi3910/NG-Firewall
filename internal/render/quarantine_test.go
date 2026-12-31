package render

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

func TestQuarantine(t *testing.T) {
	c := model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}}},
		Zones:      []api.Zone{{Name: "staff", Interfaces: []string{"lan0"}}},
		Addresses:  []api.Address{{Name: "updates", Type: api.AddressTypeStatic, Values: &[]string{"192.0.2.80"}}},
		Quarantine: &api.Quarantine{Enabled: model.Ptr(true), Zones: &[]string{"staff"}, Allow: &[]string{"updates"}},
	}
	r := Render(c, objects.Contents{})
	four, six := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("2001:db8::9")
	*r.Quarantine = []Isolated{
		{MAC: "02:00:00:00:00:01", Addrs: []netip.Addr{four, six}, Until: time.Now().Add(time.Hour)},
		{Addrs: []netip.Addr{four}, Until: time.Now().Add(time.Minute)},
		{MAC: "02:00:00:00:00:02", Until: time.Now().Add(-time.Hour)},
	}
	rules := r.Ruleset([]string{"lan0"})
	for _, want := range []string{"02:00:00:00:00:01 timeout 35", "192.0.2.9 timeout 35", "2001:db8::9 timeout 35", "ip daddr @a4_updates return", "set a4_updates {"} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q in\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "00:02 timeout") || strings.Count(rules, "192.0.2.9 timeout") != 1 {
		t.Errorf("wrong elements in\n%s", rules)
	}
	for hook, known := range map[string]string{"input": "ct state vmap", "forward": "flow add"} {
		chain := rules[strings.Index(rules, "  chain "+hook+" {"):]
		if gate, k := strings.Index(chain, "jump quarantine_"+hook), strings.Index(chain, known); gate < 0 || k < 0 || gate > k {
			t.Errorf("%s: known connections pass before the check", hook)
		}
	}
	c.Quarantine.Enabled = nil
	if off := Render(c, objects.Contents{}); strings.Contains(off.Ruleset(nil), "quarantine") {
		t.Error("there are rules while it is off")
	}
}

func TestDecoyRules(t *testing.T) {
	c := model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}}},
		Zones:      []api.Zone{{Name: "staff", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}}},
		Decoy:      &api.Decoy{Enabled: model.Ptr(true), Addresses: &[]string{"192.0.2.250"}},
	}
	rules := Render(c, objects.Contents{}).Ruleset(nil)
	if drop, access := strings.Index(rules, "ip daddr { 192.0.2.250 } drop"), strings.Index(rules, "jump access_staff"); drop < 0 || access < drop {
		t.Errorf("services of the firewall show on the decoy\n%s", rules)
	}
	if !strings.Contains(rules, "redirect to :28013") {
		t.Error("nobody answers")
	}
}
