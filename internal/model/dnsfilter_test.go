package model_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestDnsFilterChecks(t *testing.T) {
	with := func(f api.DnsFilter) string {
		c := engine.FirstConfig([]string{"eth0", "eth1"})
		c.DnsFilter = &f
		return problems(c)
	}
	if got := with(api.DnsFilter{
		Enabled: model.Ptr(true), Allow: &[]string{"good.example"},
		Categories: &[]api.DnsCategory{{Name: "adult", For: "groups", Sources: &[]string{"other-list"}}},
		Lists:      &[]api.DnsList{{Name: "My list", Kind: "block", Url: "https://example.com/a.txt"}},
		Groups:     &[]api.DnsGroup{{Name: "Kids", Networks: &[]string{"192.168.1.0/28", "2001:db8::1"}, Categories: &[]string{"adult"}, Lists: &[]string{"My list"}}},
		Rewrites:   &[]api.DnsRewrite{{Name: "nas", Domain: "*.nas.example", Type: "A", Value: "192.168.1.5", Group: model.Ptr("Kids")}},
		Hosted: &[]api.DnsHosted{{Name: "zone/house.example", Settings: model.Ptr(`{"kind":"primary"}`), Records: &[]string{"house.example. 300 NS ns.house.example."}},
			{Name: "view/house.example/inside"}, {Name: "trust-anchor/./20326"}, {Name: "key/_xfr.house"}, {Name: "rpz/a.rpz", File: model.Ptr("a CNAME .\n\tb CNAME .\n")}, {Name: "odoh"}},
	}); got != "" {
		t.Error(got)
	}
	for want, f := range map[string]api.DnsFilter{
		"is not a domain name":           {Allow: &[]string{"a b"}},
		"is not a category":              {Categories: &[]api.DnsCategory{{Name: "x", For: "everyone"}}},
		"only free for non-commercial":   {Categories: &[]api.DnsCategory{{Name: "adult", For: "everyone"}}},
		"Enter an http or https address": {Lists: &[]api.DnsList{{Name: "a", Kind: "block", Url: "file:///etc/passwd"}}},
		"used twice":                     {Lists: &[]api.DnsList{{Name: "a", Kind: "block", Url: "https://a.example/"}, {Name: "a", Kind: "block", Url: "https://b.example/"}}},
		"already in the group One":       {Groups: &[]api.DnsGroup{{Name: "One", Networks: &[]string{"10.0.0.1"}}, {Name: "Two", Networks: &[]string{"10.0.0.1/32"}}}},
		"is not an address or a network": {Groups: &[]api.DnsGroup{{Name: "One", Networks: &[]string{"10.0.0.1/24"}}}},
		"is off":                         {Groups: &[]api.DnsGroup{{Name: "One", Networks: &[]string{"10.0.0.1"}, Categories: &[]string{"games"}}}},
		"is not an IPv4 address":         {Rewrites: &[]api.DnsRewrite{{Name: "a", Domain: "a.example", Type: "A", Value: "::1"}}},
		"does not say what it is":        {Hosted: &[]api.DnsHosted{{Name: "house.example"}}},
		"There is no zone":               {Hosted: &[]api.DnsHosted{{Name: "view/house.example/inside"}}},
		"Enter JSON":                     {Hosted: &[]api.DnsHosted{{Name: "odoh", Settings: model.Ptr("[]")}}},
		"is not a record":                {Hosted: &[]api.DnsHosted{{Name: "zone/a.example", Records: &[]string{"$INCLUDE /etc/passwd x y"}}}},
		"There is no group named":        {Rewrites: &[]api.DnsRewrite{{Name: "a", Domain: "a.example", Type: "A", Value: "1.1.1.1", Group: model.Ptr("x")}}},
	} {
		if got := with(f); !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
}
