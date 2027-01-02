package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// webConfig has a website in the zone outside, and the web interface inside.
func webConfig() (Config, *api.PublishedService) {
	c := Config{
		System:       api.System{Hostname: "fw"},
		Interfaces:   []api.Interface{{Name: "wan0", Type: "ethernet", Mode: "dhcp"}, {Name: "lan0", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.168.1.1/24"}}},
		Zones:        []api.Zone{{Name: "outside", Interfaces: []string{"wan0"}}, {Name: "inside", Interfaces: []string{"lan0"}, Access: &[]api.ZoneAccess{"https"}}},
		Certificates: &[]api.Certificate{{Name: "web", Domains: []string{"www.example.com"}, Challenge: "dns", DnsAccount: Ptr("cf")}},
		DnsAccounts:  &[]api.DnsAccount{{Name: "cf", Provider: "cloudflare", Token: Ptr("x")}},
		Acme:         &api.Acme{AcceptTerms: Ptr(true)},
		PublishedServices: &[]api.PublishedService{{
			Name: "www", From: []string{"outside"}, Mode: "https", Port: 443, Certificate: Ptr("web"), HostNames: &[]string{"www.example.com"},
			Servers: []api.PublishedServer{{Name: "one", Address: "192.168.1.10", Port: 80}},
		}},
	}
	return c, &(*c.PublishedServices)[0]
}

func problems(c Config) string {
	var out []string
	for _, p := range Validate(c) {
		out = append(out, strings.Join(p.Path, " "))
	}
	return strings.Join(out, ", ")
}

// The same mistakes are refused wherever the web interface is.
func TestWebInterfaceKeepsItsPort(t *testing.T) {
	forward := func(from, addr, protocol, port string) func(*Config, *api.PublishedService) {
		return func(c *Config, _ *api.PublishedService) {
			port := port
			if port == "web" {
				port = map[bool]string{true: "443", false: "4443"}[WebPort(*c) == 443]
			}
			d := api.DestinationNat{Name: "fwd", From: from, Protocol: api.DestinationNatProtocol(protocol), Port: port, Target: "192.168.1.9"}
			if addr != "" {
				d.Address = &addr
			}
			c.DestinationNat = []api.DestinationNat{d}
		}
	}
	https := &[]api.ZoneAccess{"https"}
	tests := map[string]struct {
		change func(c *Config, s *api.PublishedService)
		want   string
	}{
		"valid":                           {func(*Config, *api.PublishedService) {}, ""},
		"forward of a range":              {forward("inside", "", "tcp", "400-5000"), "destinationNat fwd address"},
		"forward of the only address":     {forward("inside", "192.168.1.1", "tcp", "web"), "destinationNat fwd address"},
		"forward of another address":      {forward("inside", "192.168.1.2", "tcp", "web"), ""},
		"forward of udp":                  {forward("inside", "", "udp", "web"), ""},
		"forward where nobody manages it": {func(c *Config, s *api.PublishedService) { s.Port = 8443; forward("outside", "", "tcp", "web")(c, s) }, ""},
		"forward of what DHCP may give": {func(c *Config, s *api.PublishedService) {
			c.Zones[0].Access = https
			s.Port = 8443
			forward("outside", "203.0.113.2", "tcp", "web")(c, s)
		}, "destinationNat fwd address"},
		"website in its place": {func(c *Config, s *api.PublishedService) { c.Zones[0].Access = https; s.Port = WebPort(*c) }, "publishedServices www port"},
		"website in the way of a policy": {func(c *Config, s *api.PublishedService) {
			c.Policies = []api.Policy{{Name: "manage", From: "outside", To: Firewall, Action: "allow", Services: &[]string{"https"}}}
			s.Port = WebPort(*c)
		}, "publishedServices www port"},
		"website on what DHCP may give": {func(c *Config, s *api.PublishedService) {
			c.Zones[0].Access, s.Port, s.Address = https, WebPort(*c), Ptr("203.0.113.9")
		}, "publishedServices www address"},
		"website on an address of its own": {func(c *Config, s *api.PublishedService) {
			c.Interfaces[0].Addresses = &[]string{"203.0.113.9/32"}
			c.Zones[0].Access, s.Port, s.Address = https, WebPort(*c), Ptr("203.0.113.9")
		}, ""},
		"IPv6 alone is not enough": {func(c *Config, s *api.PublishedService) {
			c.Interfaces[1].Addresses = &[]string{"192.168.1.1/24", "fd00::1/64"}
			s.From, s.Port, s.Address = []string{"inside"}, WebPort(*c), Ptr("192.168.1.1")
		}, "publishedServices www address"},
		"another address is left": {func(c *Config, s *api.PublishedService) {
			c.Interfaces[1].Addresses = &[]string{"192.168.1.1/24", "192.168.1.2/24"}
			s.From, s.Port, s.Address = []string{"inside"}, WebPort(*c), Ptr("192.168.1.2")
		}, ""},
		"bastion": {func(c *Config, _ *api.PublishedService) {
			c.Bastion = &api.Bastion{Enabled: Ptr(true), From: &[]string{"inside"}, Port: Ptr(WebPort(*c))}
		}, "bastion port"},
		"AI gateway": {func(c *Config, _ *api.PublishedService) {
			c.AiGateway = &api.AiGateway{Enabled: Ptr(true), From: &[]string{"inside"}, Port: Ptr(WebPort(*c))}
		}, "aiGateway profiles, aiGateway port"},
	}
	for name, x := range tests {
		for _, port := range []int{0, 443} {
			c, s := webConfig()
			if port != 0 {
				c.System.WebPort = &port
			}
			x.change(&c, s)
			want := x.want
			if port == 443 {
				switch {
				case strings.HasSuffix(want, "www port"): // websites share the port, and lose only on the internet
					want = "publishedServices www from"
				case name == "bastion" || name == "AI gateway": // ports below 1024 are refused already
					continue
				}
			}
			if got := problems(c); got != want {
				t.Errorf("%s, port %d: got %q, want %q: %v", name, port, got, want, Validate(c))
			}
		}
	}
	c, s := webConfig()
	s.From = []string{"outside", "inside"}
	c.Zones[0].Access = https
	if p := Validate(c); len(p) > 0 {
		t.Errorf("port 443 is free for websites: %v", p)
	}
	for _, port := range []int{0, 53, 20001, 65536} {
		if c.System.WebPort = &port; problems(c) != "system webPort" {
			t.Errorf("port %d: %v", port, Validate(c))
		}
	}
}

// Policies for HTTPS to the firewall are about the web interface, wherever it is.
func TestPoliciesFollowWebInterface(t *testing.T) {
	c, _ := webConfig()
	c.Policies = []api.Policy{
		{Name: "admins", From: "outside", To: Firewall, Action: "allow", Services: &[]string{"https"}},
		{Name: "nobody", From: "inside", To: Firewall, Action: "deny", Services: &[]string{"own"}},
		{Name: "ssh", From: "inside", To: Firewall, Action: "allow", Services: &[]string{"ssh"}},
		{Name: "through", From: "inside", To: "outside", Action: "allow", Services: &[]string{"https"}},
	}
	c.Services = []api.Service{{Name: "own", Protocol: "tcp", Ports: &[]string{"400-500"}}}
	e := Effective(Effective(c))
	for i, want := range []bool{true, true, false, false} {
		if got := PortsOf(e, *e.Policies[i].Services).Has("tcp", 4443); got != want {
			t.Errorf("%s: %v", e.Policies[i].Name, got)
		}
	}
	if !ReachesWeb(e, e.Zones[0]) || !RedirectsToWeb(e, e.Zones[0]) {
		t.Error("a policy opens the web interface")
	}
	if p := Validate(c); len(p) > 0 {
		t.Error(p)
	}
	c.System.WebPort = Ptr(443)
	if e := Effective(c); slices.ContainsFunc(e.Services, func(s api.Service) bool { return s.Name == webService }) || RedirectsToWeb(e, e.Zones[0]) {
		t.Error("nothing to add on port 443")
	}
}

// A configuration from before the web interface had its own port may use that.
func TestKeepWebPort(t *testing.T) {
	tcp := Ptr(api.OpenvpnSettingsProtocolTcp)
	for name, x := range map[string]struct {
		change func(c *Config, s *api.PublishedService)
		kept   bool
	}{
		"free":              {func(*Config, *api.PublishedService) {}, false},
		"website elsewhere": {func(_ *Config, s *api.PublishedService) { s.Port = 4443 }, false},
		"website":           {func(_ *Config, s *api.PublishedService) { s.Port, s.From = 4443, []string{"inside"} }, true},
		"website on the own address": {func(_ *Config, s *api.PublishedService) {
			s.Port, s.From, s.Address = 4443, []string{"inside"}, Ptr("192.168.1.1")
		}, true},
		"forward": {func(c *Config, _ *api.PublishedService) {
			c.DestinationNat = []api.DestinationNat{{Name: "fwd", From: "inside", Protocol: "tcp", Port: "4000-5000", Target: "192.168.1.9"}}
		}, true},
		"OpenVPN": {func(c *Config, _ *api.PublishedService) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "ovpn0", Type: api.InterfaceTypeOpenvpn, Openvpn: &api.OpenvpnSettings{Port: Ptr(4443), Protocol: tcp}})
		}, true},
		"chosen": {func(c *Config, s *api.PublishedService) {
			c.System.WebPort, s.Port, s.From = Ptr(4443), 4443, []string{"inside"}
		}, false},
	} {
		c, s := webConfig()
		x.change(&c, s)
		if KeepWebPort(&c); (WebPort(c) == 443) != x.kept {
			t.Errorf("%s: on port %d", name, WebPort(c))
		}
	}
}

// A zone with access api gets the port, and port 443 for programs from before.
func TestWebPortOfAnApiZone(t *testing.T) {
	c, _ := webConfig()
	z := api.Zone{Name: "lab", Interfaces: []string{"lab0"}, Access: &[]api.ZoneAccess{api.ZoneAccessApi}}
	if !Manages(c, z, 4443) || Manages(c, z, 443) || !RedirectsToWeb(c, z) || ReachesWeb(c, z) {
		t.Errorf("4443 %t, 443 %t, redirect %t", Manages(c, z, 4443), Manages(c, z, 443), RedirectsToWeb(c, z))
	}
}
