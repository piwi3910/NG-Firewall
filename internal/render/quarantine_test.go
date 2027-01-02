package render

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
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
	for hook, known := range map[string]string{"input": "ct state vmap", "forward": "jump fast_path"} {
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

func TestBlockedSenders(t *testing.T) {
	c := model.Config{
		Interfaces:     []api.Interface{{Name: "wan0", Type: "ethernet", Mode: "dhcp"}},
		Zones:          []api.Zone{{Name: "internet", Interfaces: []string{"wan0"}}},
		BlockAttackers: &api.BlockAttackers{Enabled: model.Ptr(true), Zones: &[]string{"internet"}},
	}
	r := Render(c, objects.Contents{})
	in := []Isolated{
		{Blocked: netip.MustParsePrefix("203.0.113.9/32"), Until: time.Now().Add(time.Hour)},
		{Blocked: netip.MustParsePrefix("2001:db8:9::/64"), Until: time.Now().Add(time.Hour)},
	}
	*r.Quarantine = in
	rules := r.Ruleset([]string{"wan0"})
	for _, want := range []string{"203.0.113.9/32 timeout 35", "2001:db8:9::/64 timeout 35", `iifname { "wan0" } ip saddr @blocked_ip4 drop`} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q in\n%s", want, rules)
		}
	}
	if up := QuarantineUpdate(c, in); strings.Contains(up, isolatedMACs) || !strings.Contains(up, "add element inet kvguard blocked_ip4 { 203.0.113.9/32 timeout") {
		t.Errorf("wrong update\n%s", up)
	}
	c.BlockAttackers.Enabled = nil
	if off := Render(c, objects.Contents{}); strings.Contains(off.Ruleset(nil), "blocked_ip") {
		t.Error("there are rules while it is off")
	}
}

// A restricted device reaches the internet and DNS and NTP of the firewall, and
// nothing inside.
func TestRestricted(t *testing.T) {
	c := model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}}, {Name: "wan0", Type: "ethernet", Mode: "dhcp"}},
		Zones:      []api.Zone{{Name: "staff", Interfaces: []string{"lan0"}}, {Name: "internet", Interfaces: []string{"wan0"}}},
		SourceNat:  []api.SourceNat{{Name: "out", To: "internet"}},
		Quarantine: &api.Quarantine{Enabled: model.Ptr(true), Zones: &[]string{"staff"}, Notice: model.Ptr(true), Rules: &[]api.QuarantineRule{}},
	}
	r := Render(c, objects.Contents{})
	a := netip.MustParseAddr("192.0.2.9")
	*r.Quarantine = []Isolated{{MAC: "02:00:00:00:00:01", Addrs: []netip.Addr{a}, Until: time.Now().Add(time.Hour), Internet: true}}
	rules := r.Ruleset([]string{"lan0", "wan0"})
	part := func(name string) string {
		_, rest, _ := strings.Cut(rules, "  chain "+name+" {")
		body, _, _ := strings.Cut(rest, "\n  }")
		return body
	}
	for chain, want := range map[string][]string{
		"restricted_forward": {"wan0", "return", "drop"},
		"restricted_input":   {"53", "123", "drop"},
	} {
		for _, w := range want {
			if !strings.Contains(part(chain), w) {
				t.Errorf("no %q in %s:%s", w, chain, part(chain))
			}
		}
		if body := strings.TrimSpace(part(chain)); !strings.HasSuffix(body, "drop") {
			t.Errorf("%s does not end with a drop: %s", chain, body)
		}
	}
	if !strings.Contains(part("quarantine_notice"), "28068") {
		t.Errorf("no page for isolated devices\n%s", rules)
	}
}

func TestDecoyServices(t *testing.T) {
	c := model.Config{
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}}},
		Decoy:      &api.Decoy{Enabled: model.Ptr(true), Addresses: &[]string{"192.0.2.250"}, Services: &[]api.DecoyServices{api.DecoyServicesSsh, api.DecoyServicesRdp}},
	}
	if rules := Render(c, objects.Contents{}).Ruleset(nil); !strings.Contains(rules, "ip daddr { 192.0.2.250 } tcp dport { 22, 3389 } redirect") {
		t.Errorf("not only the chosen services\n%s", rules)
	}
}
