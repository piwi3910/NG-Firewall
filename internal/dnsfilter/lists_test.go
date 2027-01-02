package dnsfilter

import (
	"context"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The filter only knows domains. What changes there must not undo the domain lists,
// also when an override allows a domain that is in one.
func TestDomainListsStay(t *testing.T) {
	m, f, c := start(t)
	c.DomainLists = &[]api.DomainList{{Name: "school", Domains: &[]string{"maths.example", "atlas.example"}}}
	c.DnsFilter.Allow = &[]string{"school", "good.example"}
	c.DnsFilter.Groups = &[]api.DnsGroup{{Name: "kids", Networks: &[]string{"192.168.1.9/32"}, Allow: &[]string{"school"}}}
	c.ThreatBlocking = &api.ThreatBlocking{Overrides: &[]api.ThreatOverride{
		{Value: "maths.example", Action: api.ThreatOverrideActionAllow}, {Value: "extra.example", Action: api.ThreatOverrideActionAllow}}}
	m.Change = func(_ context.Context, _, _ string, change func(*model.Config) error) error {
		n := model.Clone(*c)
		if err := change(&n); err != nil {
			return err
		}
		*c = n
		m.Running(model.Effective(n))
		return nil
	}
	m.Running(model.Effective(*c))
	settle(t, m)
	if len(f.config.Allowlist) != 4 {
		t.Fatal("the filter has", f.config.Allowlist)
	}
	f.config.Allowlist = append(f.config.Allowlist, "new.example")
	settle(t, m)
	if allowed(c) != "school good.example new.example" {
		t.Error("the configuration has", allowed(c))
	}
	if g := (*c.DnsFilter.Groups)[0]; len(*g.Allow) != 1 || (*g.Allow)[0] != "school" {
		t.Error("the group has", *g.Allow)
	}
	f.config.Allowlist = []string{"maths.example", "good.example"}
	settle(t, m)
	if allowed(c) != "maths.example good.example" {
		t.Error("without one of its domains, the list still counts:", allowed(c))
	}
}
