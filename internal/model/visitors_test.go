package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestVisitorSignIn(t *testing.T) {
	make := func(change func(c *Config, p *api.Policy)) []string {
		c := network()
		c.Acme = &api.Acme{AcceptTerms: ptr(true)}
		c.Certificates = &[]api.Certificate{{Name: "web", Domains: []string{"wiki.example.com", "login.example.com"}, Challenge: "http", Zone: ptr("outside")}}
		c.Services = []api.Service{{Name: "web", Protocol: "tcp", Ports: &[]string{"443"}}}
		c.Users = append(c.Users, api.User{Name: "anna"})
		c.ServerPools = &[]api.ServerPool{{Name: "wiki", Servers: []api.PublishedServer{{Name: "a", Address: "192.168.1.10", Port: 80}}}}
		p := api.Policy{Name: "wiki", From: "outside", Action: "allow", Services: &[]string{"web"}, Users: &[]string{"anna"}, SignIn: &api.VisitorSignIn{Enabled: ptr(true)},
			SendTo: &api.SendTo{Pool: ptr("wiki"), Certificate: ptr("web"), HostNames: &[]string{"wiki.example.com"}}}
		change(&c, &p)
		c.Policies = []api.Policy{p}
		var out []string
		for _, x := range Validate(c) {
			if x.Path[0] != "zones" && x.Path[0] != "users" && x.Path[0] != "system" {
				out = append(out, strings.Join(x.Path, " "))
			}
		}
		return out
	}
	for name, x := range map[string]struct {
		change func(c *Config, p *api.Policy)
		want   string
	}{
		"fine":           {func(*Config, *api.Policy) {}, ""},
		"one place":      {func(c *Config, _ *api.Policy) { c.SignIn.VisitorHost = ptr("login.example.com") }, ""},
		"no certificate": {func(c *Config, _ *api.Policy) { c.SignIn.VisitorHost = ptr("other.example.com") }, "signIn visitorHost"},
		"not a name":     {func(c *Config, _ *api.Policy) { c.SignIn.VisitorHost = ptr("https://login.example.com") }, "signIn visitorHost"},
		"any name": {func(c *Config, p *api.Policy) {
			c.SignIn.VisitorHost = ptr("login.example.com")
			p.SendTo.HostNames = nil
		}, "policies wiki sendTo hostNames"},
		"without encryption": {func(_ *Config, p *api.Policy) {
			p.SendTo.Mode = ptr(api.SendToMode("http"))
			p.SendTo.Certificate = nil
		}, "policies wiki signIn enabled"},
		"taken to the AI gateway": {func(c *Config, p *api.Policy) {
			p.Ai = ptr(api.PolicyAiGateway)
			c.Decryption = &api.Decryption{Enabled: ptr(true)}
			c.AiGateway = &api.AiGateway{Enabled: ptr(true), From: &[]string{"inside"}, Profiles: &[]api.AiProfile{{Name: "all"}}}
		}, "policies wiki ai"},
		"a bad path":          {func(_ *Config, p *api.Policy) { p.SignIn.OpenPaths = &[]string{"/"} }, "policies wiki signIn openPaths"},
		"users without it":    {func(_ *Config, p *api.Policy) { p.SignIn = nil }, "policies wiki users"},
		"users, turned off":   {func(_ *Config, p *api.Policy) { p.SignIn.Enabled = nil }, "policies wiki users"},
		"no pool":             {func(_ *Config, p *api.Policy) { p.SendTo = &api.SendTo{Address: ptr("192.168.1.10")} }, "policies wiki signIn"},
		"nothing to send to":  {func(_ *Config, p *api.Policy) { p.SendTo, p.To = nil, "servers" }, "policies wiki signIn"},
		"refused all the way": {func(_ *Config, p *api.Policy) { p.SendTo, p.To, p.Action = nil, "servers", "deny" }, "policies wiki signIn"},
	} {
		if got := strings.Join(make(x.change), ", "); got != x.want {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
	}
}
