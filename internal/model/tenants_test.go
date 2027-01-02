package model

import (
	"reflect"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const someID = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"

func TestTenantRestrictions(t *testing.T) {
	c := Config{
		Zones: []api.Zone{{Name: "lan"}, {Name: "wan"}}, Decryption: &api.Decryption{Enabled: Ptr(true)},
		Users: []api.User{{Name: "anna"}}, Addresses: []api.Address{{Name: "tv"}},
		TenantRestrictions: &[]api.TenantRestriction{{Name: "work", Services: &[]api.TenantService{
			{Service: "google", Tenants: &[]string{"example.com", "visitor_accounts"}, BypassUsers: &[]string{"anna"}, BypassSources: &[]string{"tv"}},
			{Service: "microsoft", Tenants: &[]string{"example.com"}, Directory: Ptr(someID)},
			{Service: "microsoft-v2", Disabled: Ptr(true)},
			{Service: "cursor", Tenants: &[]string{"org:1001", "team:70"}},
			{Service: "atlassian", Tenants: &[]string{"abc:def"}},
			{Service: "dropbox", Tenants: &[]string{"dbtid:AAA_b-c"}},
		}}},
		Policies: []api.Policy{{Name: "p", From: "lan", To: "wan", Action: api.PolicyActionAllow, TenantRestriction: Ptr("work")}},
	}
	service := func(c *Config, i int) *api.TenantService { return &(*(*c.TenantRestrictions)[0].Services)[i] }
	checked(t, c, (*checker).tenantRestrictions, map[string]func(c *Config, p *api.Policy){
		"policies.p.tenantRestriction: Turn on SSL":                       func(c *Config, _ *api.Policy) { c.Decryption = nil },
		"policies.p.tenantRestriction: Only a policy that allows":         func(_ *Config, p *api.Policy) { p.Action = api.PolicyActionDeny },
		"policies.p.tenantRestriction: There is no tenant restriction":    func(_ *Config, p *api.Policy) { p.TenantRestriction = Ptr("x") },
		"policies.p.tenantRestriction: work has no services":              func(c *Config, _ *api.Policy) { (*c.TenantRestrictions)[0].Services = nil },
		"services.google.tenants: \"a,b.com\" cannot":                     func(c *Config, _ *api.Policy) { service(c, 0).Tenants = &[]string{"a,b.com"} },
		"services.google.tenants: Enter the domain":                       func(c *Config, _ *api.Policy) { service(c, 0).Tenants = nil },
		"services.google.bypassUsers: There is no user or group named":    func(c *Config, _ *api.Policy) { service(c, 0).BypassUsers = &[]string{"bob"} },
		"services.google.bypassSources: There is no address object named": func(c *Config, _ *api.Policy) { service(c, 0).BypassSources = &[]string{"x"} },
		"services.google.directory: Only microsoft":                       func(c *Config, _ *api.Policy) { service(c, 0).Directory = Ptr(someID) },
		"services.atlassian.tenants: atlassian takes only one":            func(c *Config, _ *api.Policy) { service(c, 4).Tenants = &[]string{"a:b", "c:d"} },
		"services.microsoft-v2.service: Microsoft takes either": func(c *Config, _ *api.Policy) {
			service(c, 2).Disabled, service(c, 2).Tenants = nil, &[]string{someID + ":" + someID}
		},
		"proxy.tenantRestriction: Turn on SSL inspection": func(c *Config, p *api.Policy) {
			c.Decryption, p.TenantRestriction, c.Proxy = nil, nil, &api.ProxyServer{Enabled: Ptr(true), TenantRestriction: Ptr("work")}
		},
	})
	if h := TenantHeaders(*service(&c, 3)); h[0].Set["X-Cursor-Allowed-Tenants"] != "v1.orgs=1001;teams=70" {
		t.Error(h)
	}
	for s := range tenantServices {
		if !s.Valid() || len(TenantHosts(s)) == 0 {
			t.Errorf("%s: %v", s, TenantHosts(s))
		}
	}
}

// What was one list for all policies keeps working.
func TestEarlierTenants(t *testing.T) {
	c := Config{
		CompanyAccounts: &api.CompanyAccounts{Google: &[]string{"example.com"}, Microsoft: &[]string{"example.com"}, MicrosoftDirectory: Ptr(someID)},
		Policies:        []api.Policy{{Name: "a", CompanyAccounts: Ptr(true)}, {Name: "b", CompanyAccounts: Ptr(false)}, {Name: "c"}},
		RuleSets:        &[]api.RuleSet{{Name: "r", Policies: []api.Policy{{Name: "d", CompanyAccounts: Ptr(true)}}}},
	}
	before := Clone(c)
	now := c
	convertTenants(&now)
	if !reflect.DeepEqual(c.Policies, before.Policies) || !reflect.DeepEqual(c.RuleSets, before.RuleSets) {
		t.Error("the configuration before was changed")
	}
	want := []api.TenantRestriction{{Name: "company", Services: &[]api.TenantService{
		{Service: "google", Tenants: &[]string{"example.com"}}, {Service: "microsoft", Tenants: &[]string{"example.com"}, Directory: Ptr(someID)}}}}
	if now.CompanyAccounts != nil || !reflect.DeepEqual(*now.TenantRestrictions, want) {
		t.Errorf("%+v", now.TenantRestrictions)
	}
	for _, p := range append(now.Policies, (*now.RuleSets)[0].Policies...) {
		if on := p.Name == "a" || p.Name == "d"; p.CompanyAccounts != nil || (Str(p.TenantRestriction) == "company") != on {
			t.Errorf("%+v", p)
		}
	}
}
