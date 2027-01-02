package server

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestDecisions(t *testing.T) {
	s, _, _ := newServer(t)
	c := model.Clone(s.engine.View())
	c.Addresses = append(c.Addresses, api.Address{Name: "drop", Type: api.AddressTypeFeed, Catalog: model.Ptr(api.AddressCatalogSpamhausDrop)})
	now := time.Now()
	nowhere := func(netip.Addr) bool { return false }
	do := func(action, about, value string, fine bool) {
		t.Helper()
		next := model.Clone(c)
		_, err := s.decide(&next, api.ThreatDecision{Action: api.ThreatDecisionAction(action), About: api.ThreatDecisionAbout(about), Value: value}, "admin", now, nowhere)
		if (err == nil) != fine {
			t.Fatal(action, about, value, err)
		}
		if err == nil {
			if p := model.Validate(next); len(p) > 0 {
				t.Fatal(action, about, value, p)
			}
			c = next
		}
	}
	do("block", "address", "198.51.100.9", false) // threat blocking is off
	c.ThreatBlocking = &api.ThreatBlocking{Enabled: model.Ptr(true), Zones: &[]string{"outside"}, Lists: &[]string{"drop"}}
	do("block", "address", "198.51.100.9", true)
	do("block", "address", "198.51.100.10", true)
	do("block", "address", "198.51.100.9", true)
	do("allow", "address", "198.51.100.9", true)
	do("block", "address", "203.0.113.0/24", true)
	if l := *c.ThreatBlocking.Overrides; len(l) != 3 || l[0].Action != api.ThreatOverrideActionAllow || l[1].Action != api.ThreatOverrideActionBlock || *l[0].By != "admin" {
		t.Errorf("%+v", l)
	}
	// What earlier versions wrote goes when the opposite is decided.
	c.Addresses = append(c.Addresses, api.Address{Name: blockedThreats, Type: api.AddressTypeStatic, Values: &[]string{"198.51.100.20"}})
	c.ThreatBlocking.Lists = &[]string{"drop", blockedThreats}
	do("allow", "address", "198.51.100.20", true)
	if l := *c.ThreatBlocking.Lists; !slices.Equal(l, []string{"drop"}) || ownList(&c, blockedThreats) >= 0 {
		t.Errorf("%+v", c.ThreatBlocking)
	}
	do("block", "address", "192.168.1.4", false)
	do("allow", "signature", "2001219", true)
	do("block", "signature", "2001219", true)
	if l := *c.Ips.Exceptions; len(l) != 1 || l[0].Action != api.IpsExceptionActionBlock {
		t.Error(l)
	}
	do("allow", "category", "games", true)
	do("block", "category", "games", true)
	if l := *c.Ips.Categories; len(l) != 1 || *l[0].Action != api.IpsCategoryActionBlock {
		t.Error(l)
	}
	do("allow", "domain", "x.example", false) // the filter is off
	do("block", "domain", "x.example", false)
	c.DnsFilter = &api.DnsFilter{Enabled: model.Ptr(true), Allow: &[]string{"x.example"}}
	do("block", "domain", "X.example.", true)
	if l := *c.ThreatBlocking.Overrides; len(l) != 5 || l[4].Value != "x.example" || len(*c.DnsFilter.Allow) != 0 {
		t.Errorf("%+v %v", l, *c.DnsFilter.Allow)
	}
	do("allow", "nothing", "x", false)
}
