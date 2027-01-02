package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestPublishedServiceChecks(t *testing.T) {
	base := func() (Config, *api.PublishedService) {
		c := Config{
			System:     api.System{Hostname: "fw"},
			Interfaces: []api.Interface{{Name: "wan0", Type: "ethernet", Mode: "dhcp"}, {Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.168.1.1/24"}}},
			Zones:      []api.Zone{{Name: "outside", Interfaces: []string{"wan0"}}, {Name: "inside", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}}},
			Acme:       &api.Acme{AcceptTerms: Ptr(true)},
			Certificates: &[]api.Certificate{
				{Name: "web", Domains: []string{"example.com", "www.example.com"}, Challenge: "http", Zone: Ptr("outside")},
				{Name: "wild", Domains: []string{"*.example.com"}, Challenge: "dns", DnsAccount: Ptr("cf")},
			},
			DnsAccounts: &[]api.DnsAccount{{Name: "cf", Provider: "cloudflare", Token: Ptr("x")}},
			PublishedServices: &[]api.PublishedService{{
				Name: "www", From: []string{"outside"}, Mode: "https", Port: 443, Certificate: Ptr("web"), HostNames: &[]string{"www.example.com"},
				Servers: []api.PublishedServer{{Name: "one", Address: "192.168.1.10", Port: 80}},
			}},
		}
		return c, &(*c.PublishedServices)[0]
	}
	other := func(c *Config, s api.PublishedService) {
		s.Name = "other"
		if s.Servers == nil {
			s.Servers = []api.PublishedServer{{Name: "one", Address: "nas", Port: 80}}
		}
		*c.PublishedServices = append(*c.PublishedServices, s)
	}
	tests := map[string]struct {
		change func(c *Config, s *api.PublishedService)
		want   string // path of the only problem, or nothing
	}{
		"valid":                   {func(*Config, *api.PublishedService) {}, ""},
		"name not in certificate": {func(_ *Config, s *api.PublishedService) { s.HostNames = &[]string{"mail.example.com"} }, "publishedServices www hostNames"},
		"wildcard covers one part": {func(_ *Config, s *api.PublishedService) {
			s.Certificate, s.HostNames = Ptr("wild"), &[]string{"a.b.example.com"}
		}, "publishedServices www hostNames"},
		"wildcard covers": {func(_ *Config, s *api.PublishedService) {
			s.Certificate, s.HostNames = Ptr("wild"), &[]string{"A.example.com"}
		}, ""},
		"path cannot add settings": {func(_ *Config, s *api.PublishedService) { s.Path = Ptr("/a } or { always_true") }, "publishedServices www path"},
		"health path neither":      {func(_ *Config, s *api.PublishedService) { s.HealthPath = Ptr("/a b") }, "publishedServices www healthPath"},
		"server neither":           {func(_ *Config, s *api.PublishedService) { s.Servers[0].Address = "10.0.0.1:80 check" }, "publishedServices www servers one address"},
		"takes over management": {func(_ *Config, s *api.PublishedService) {
			s.From, s.Address = []string{"inside"}, Ptr("192.168.1.1")
		}, "publishedServices www address"},
		"second name on a port": {func(c *Config, _ *api.PublishedService) {
			other(c, api.PublishedService{From: []string{"outside"}, Mode: "https", Port: 443, Certificate: Ptr("web"), HostNames: &[]string{"example.com"}})
		}, ""},
		"same name on a port": {func(c *Config, _ *api.PublishedService) {
			other(c, api.PublishedService{From: []string{"outside"}, Mode: "https", Port: 443, Certificate: Ptr("web"), HostNames: &[]string{"WWW.example.com"}})
		}, "publishedServices other hostNames"},
		"same name, other path": {func(c *Config, _ *api.PublishedService) {
			other(c, api.PublishedService{From: []string{"outside"}, Mode: "https", Port: 443, Certificate: Ptr("web"), HostNames: &[]string{"www.example.com"}, Path: Ptr("/api")})
		}, ""},
		"other mode on a port": {func(c *Config, _ *api.PublishedService) {
			other(c, api.PublishedService{From: []string{"outside"}, Mode: "tcp", Port: 443})
		}, "publishedServices other port"},
		"redirect meets http": {func(c *Config, s *api.PublishedService) {
			s.RedirectHttp = Ptr(true)
			other(c, api.PublishedService{From: []string{"outside"}, Mode: "http", Port: 80, HostNames: &[]string{"plain.example.com"}})
		}, ""},
		"port forward in the way": {func(c *Config, _ *api.PublishedService) {
			c.DestinationNat = []api.DestinationNat{{Name: "fwd", From: "outside", Protocol: "tcp", Port: "400-500", Target: "192.168.1.9"}}
		}, "publishedServices www port"},
		"port forward stops the authority": {func(c *Config, _ *api.PublishedService) {
			c.DestinationNat = []api.DestinationNat{{Name: "fwd", From: "outside", Protocol: "tcp", Port: "80", Target: "192.168.1.9"}}
		}, "certificates web zone"},
		"terms": {func(c *Config, _ *api.PublishedService) { c.Acme = nil }, "acme acceptTerms"},
		"wildcard needs dns": {func(c *Config, _ *api.PublishedService) {
			(*c.Certificates)[0].Domains = append((*c.Certificates)[0].Domains, "*.example.org")
		}, "certificates web domains"},
		"port 443 for the authority": {func(c *Config, _ *api.PublishedService) { (*c.Certificates)[0].Challenge = "tls-alpn" }, ""},
		"port 443 is taken": {func(c *Config, s *api.PublishedService) {
			(*c.Certificates)[0].Challenge = "tls-alpn"
			s.Mode, s.Certificate, s.HostNames = "tcp", nil, nil
		}, "certificates web zone"},
		"provider with several settings": {func(c *Config, _ *api.PublishedService) {
			(*c.DnsAccounts)[0] = api.DnsAccount{Name: "cf", Provider: "route53", Settings: &[]api.DnsAccountSetting{{Name: "aws-access-key-id", Value: Ptr("AK")}, {Name: "aws-secret-access-key", Secret: Ptr("s")}}}
		}, ""},
		"setting is missing": {func(c *Config, _ *api.PublishedService) {
			(*c.DnsAccounts)[0] = api.DnsAccount{Name: "cf", Provider: "route53", Settings: &[]api.DnsAccountSetting{{Name: "aws-access-key-id", Value: Ptr("AK")}}}
		}, "dnsAccounts cf settings aws-secret-access-key"},
		"secret in the open": {func(c *Config, _ *api.PublishedService) {
			(*c.DnsAccounts)[0].Settings = &[]api.DnsAccountSetting{{Name: "cf-zone-api-token", Value: Ptr("AK")}}
		}, "dnsAccounts cf settings cf-zone-api-token value"},
		"unknown setting": {func(c *Config, _ *api.PublishedService) {
			(*c.DnsAccounts)[0].Settings = &[]api.DnsAccountSetting{{Name: "path", Value: Ptr("x")}}
		}, "dnsAccounts cf settings path"},
		"unknown provider": {func(c *Config, _ *api.PublishedService) { (*c.DnsAccounts)[0].Provider = "exec" }, "dnsAccounts cf provider"},
		"half a key":       {func(c *Config, _ *api.PublishedService) { c.Acme.ExternalKeyId = Ptr("x") }, "acme externalKeyId"},
		"nothing uploaded": {func(c *Config, _ *api.PublishedService) {
			(*c.Certificates)[1] = api.Certificate{Name: "wild", Domains: []string{}, Challenge: "upload"}
		}, "certificates wild chain"},
		"web interface beside it inside": {func(_ *Config, s *api.PublishedService) { s.From = []string{"outside", "inside"} }, ""},
		"web interface in its place": {func(c *Config, _ *api.PublishedService) {
			c.Zones[0].Access = &[]api.ZoneAccess{"https"}
		}, "publishedServices www from"},
		"web interface beside an address of its own": {func(c *Config, s *api.PublishedService) {
			c.Zones[0].Access, s.Address = &[]api.ZoneAccess{"https"}, Ptr("203.0.113.9")
		}, ""},
		"port forward takes the web interface": {func(c *Config, _ *api.PublishedService) {
			c.DestinationNat = []api.DestinationNat{{Name: "fwd", From: "inside", Protocol: "tcp", Port: "400-500", Target: "192.168.1.9"}}
		}, "destinationNat fwd address"},
		"port forward takes its only address": {func(c *Config, _ *api.PublishedService) {
			c.DestinationNat = []api.DestinationNat{{Name: "fwd", From: "inside", Address: Ptr("192.168.1.1"), Protocol: "tcp", Port: "443", Target: "192.168.1.9"}}
		}, "destinationNat fwd address"},
		"port forward for another address": {func(c *Config, _ *api.PublishedService) {
			c.DestinationNat = []api.DestinationNat{{Name: "fwd", From: "inside", Address: Ptr("192.168.1.2"), Protocol: "tcp", Port: "443", Target: "192.168.1.9"}}
		}, ""},
		"port forward for udp": {func(c *Config, _ *api.PublishedService) {
			c.DestinationNat = []api.DestinationNat{{Name: "fwd", From: "inside", Protocol: "udp", Port: "443", Target: "192.168.1.9"}}
		}, ""},
		"IPv6 alone is not enough": {func(c *Config, s *api.PublishedService) {
			c.Interfaces[1].Addresses = &[]string{"192.168.1.1/24", "fd00::1/64"}
			s.From, s.Address = []string{"inside"}, Ptr("192.168.1.1")
		}, "publishedServices www address"},
		"another address for the web interface": {func(c *Config, s *api.PublishedService) {
			c.Interfaces[1].Addresses = &[]string{"192.168.1.1/24", "192.168.1.2/24"}
			s.From, s.Address = []string{"inside"}, Ptr("192.168.1.2")
		}, ""},
		"web interface": {func(c *Config, _ *api.PublishedService) { c.System.Certificate = Ptr("nope") }, "system certificate"},
	}
	for name, x := range tests {
		t.Run(name, func(t *testing.T) {
			c, s := base()
			x.change(&c, s)
			var got []string
			for _, p := range Validate(c) {
				got = append(got, strings.Join(p.Path, " "))
			}
			want := []string{}
			if x.want != "" {
				want = append(want, x.want)
			}
			if !slices.Equal(got, want) && !(len(got) == 0 && len(want) == 0) {
				t.Errorf("got %v, want %v: %v", got, want, Validate(c))
			}
		})
	}
}
