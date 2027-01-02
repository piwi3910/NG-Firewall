package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// A reverse proxy that policies name must do the same as its settings written
// into each of them.
func TestReverseProxyIsItsSettings(t *testing.T) {
	make := func(to func(c *Config) *api.SendTo) Config {
		c := network()
		c.Certificates = &[]api.Certificate{{Name: "shop", Domains: []string{"shop.example.com"}}}
		c.ServerPools = &[]api.ServerPool{{Name: "web", Servers: []api.PublishedServer{{Name: "a", Address: "192.168.1.10", Port: 80}}}}
		s := to(&c)
		c.Policies = []api.Policy{
			{Name: "in", From: "outside", Action: "allow", Services: &[]string{"https"}, SendTo: s},
			{Name: "set", From: "inside", To: "servers", Action: "apply", RuleSet: ptr("own")},
		}
		c.RuleSets = &[]api.RuleSet{{Name: "own", Policies: []api.Policy{{Name: "shop", Action: "allow", Services: &[]string{"https"}, SendTo: s}}}}
		return c
	}
	direct := make(func(*Config) *api.SendTo {
		return &api.SendTo{Pool: ptr("web"), Mode: ptr(api.SendToModeHttps), Certificate: ptr("shop"), HostNames: &[]string{"shop.example.com"}, RedirectHttp: ptr(true)}
	})
	named := make(func(c *Config) *api.SendTo {
		c.ReverseProxies = &[]api.ReverseProxy{{Name: "shop", Pool: "web", Certificate: ptr("shop"), HostNames: &[]string{"shop.example.com"}, RedirectHttp: ptr(true)}}
		return &api.SendTo{ReverseProxy: ptr("shop")}
	})
	a, b := Effective(direct), Effective(named)
	if len(List(a.PublishedServices)) == 0 {
		t.Fatal("nothing is published")
	}
	for i := range *b.PublishedServices {
		if s := &(*b.PublishedServices)[i]; Str(s.ReverseProxy) != "shop" {
			t.Errorf("%s does not say where its settings are", s.Name)
		} else {
			s.ReverseProxy = nil
		}
	}
	for _, p := range b.Policies {
		if p.SendTo != nil {
			p.SendTo.ReverseProxy = nil
		}
	}
	if x, y := asJSON(t, a.PublishedServices), asJSON(t, b.PublishedServices); x != y {
		t.Errorf("directly:\n%s\nwith a reverse proxy:\n%s", x, y)
	}
	if x, y := asJSON(t, a.Policies), asJSON(t, b.Policies); x != y {
		t.Errorf("directly:\n%s\nwith a reverse proxy:\n%s", x, y)
	}
	if z := ServersZone(named, named.Policies[0]); z != "servers" {
		t.Errorf("the servers are in zone %q", z)
	}

	// What is wrong shows where it is set.
	said := func(c Config, where string) bool {
		return slices.ContainsFunc(Validate(c), func(p api.Problem) bool { return strings.Join(p.Path, " ") == where })
	}
	(*named.ReverseProxies)[0].HostNames = &[]string{"other.example.com"}
	if !said(named, "reverseProxies shop hostNames") {
		t.Errorf("a name that the certificate lacks: %v", Validate(named))
	}
	(*named.ReverseProxies)[0].Pool = "gone"
	if !said(named, "reverseProxies shop pool") {
		t.Errorf("a missing pool: %v", Validate(named))
	}
	named.Policies[0].SendTo = &api.SendTo{ReverseProxy: ptr("shop"), Pool: ptr("web")}
	if !said(named, "policies in sendTo reverseProxy") {
		t.Errorf("two places for the servers: %v", Validate(named))
	}
	named.Policies[0].SendTo = &api.SendTo{ReverseProxy: ptr("nothing")}
	if !said(named, "policies in sendTo reverseProxy") {
		t.Errorf("a reverse proxy that is not there: %v", Validate(named))
	}
}
