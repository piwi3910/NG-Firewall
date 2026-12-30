package model

import (
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func TestNetworkMistakes(t *testing.T) {
	none, static := api.InterfaceModeNone, api.InterfaceModeStatic
	good := func() Config {
		c := Config{
			System: api.System{Hostname: "fw"},
			Interfaces: []api.Interface{
				{Name: "eth0", Type: api.InterfaceTypeEthernet, Mode: none}, {Name: "eth1", Type: api.InterfaceTypeEthernet, Mode: none},
				{Name: "dsl", Type: api.InterfaceTypePppoe, Mode: none, Parent: Ptr("eth0"), Username: Ptr("u"), Password: Ptr("p"), RequestPrefix: Ptr(60)},
				{Name: "lan", Type: api.InterfaceTypeBond, Mode: static, Members: &[]string{"eth1"}, Addresses: &[]string{"10.0.0.1/24"}, PrefixFrom: Ptr("dsl")},
				{Name: "iot", Type: api.InterfaceTypeVlan, Mode: static, Parent: Ptr("lan"), VlanId: Ptr(5), PrefixFrom: Ptr("dsl")},
			},
			Zones: []api.Zone{{Name: "in", Interfaces: []string{"lan"}, Access: &[]api.ZoneAccess{"https"}}},
			Dhcp:  []api.DhcpServer{{Interface: "lan", Start: "10.0.0.2", End: "10.0.0.9"}},
		}
		Normalize(&c)
		return c
	}
	if p := Validate(good()); len(p) > 0 {
		t.Fatalf("%+v", p)
	}
	if ids := PrefixIDs(good()); ids["lan"] != 0 || ids["iot"] != 5 {
		t.Errorf("networks: %v", ids)
	}
	opt := func(code, value string) func(*Config) {
		return func(c *Config) { c.Dhcp[0].Options = &[]api.DhcpOption{{Code: code, Value: value}} }
	}
	alert := func(a api.AlertTarget) func(*Config) {
		a.Name = "a"
		return func(c *Config) { c.Alerts = &[]api.AlertTarget{a} }
	}
	for name, x := range map[string]struct {
		path string
		do   func(*Config)
	}{
		"two networks with one number": {"interfaces iot prefixId", func(c *Config) { c.Interfaces[4].PrefixId = Ptr(0); c.Interfaces[3].PrefixId = Ptr(0) }},
		"a number beyond the prefix":   {"interfaces iot prefixId", func(c *Config) { c.Interfaces[4].PrefixId = Ptr(16) }},
		"a prefix from nowhere":        {"interfaces lan prefixFrom", func(c *Config) { c.Interfaces[3].PrefixFrom = Ptr("eth0") }},
		"a prefix on a static port":    {"interfaces lan requestPrefix", func(c *Config) { c.Interfaces[3].RequestPrefix = Ptr(56) }},
		"an empty bond":                {"interfaces lan members", func(c *Config) { c.Interfaces[3].Members = nil }},
		"a VLAN in a bond":             {"interfaces lan members", func(c *Config) { c.Interfaces[3].Members = &[]string{"iot"} }},
		"a VLAN on a bond member":      {"interfaces iot parent", func(c *Config) { c.Interfaces[4].Parent = Ptr("eth1") }},
		"shaping without speed":        {"shaping dsl uploadMbit", func(c *Config) { c.Shaping = &[]api.Shaping{{Interface: "dsl", DownloadMbit: 5}} }},
		"shaping nothing":              {"shaping x", func(c *Config) { c.Shaping = &[]api.Shaping{{Interface: "x", DownloadMbit: 5, UploadMbit: 5}} }},
		"an option of the firewall":    {"dhcp lan options 51", opt("51", "5")},
		"an option that is no number":  {"dhcp lan options 6 6", opt("6 6", "5")},
		"an option with a new line":    {"dhcp", opt("66", "x\ndhcp-script=/bin/sh")},
		"an option with a quote":       {"dhcp lan options 66 value", opt("66", `x"y`)},
		"a relay next to a server":     {"dhcpRelay lan", func(c *Config) { c.DhcpRelay = &[]api.DhcpRelay{{Interface: "lan", Servers: &[]string{"10.0.0.7"}}} }},
		"a relay without IPv4":         {"dhcpRelay iot", func(c *Config) { c.DhcpRelay = &[]api.DhcpRelay{{Interface: "iot", Servers: &[]string{"10.0.0.7"}}} }},
		"a domain with a slash":        {"dns domains a/b", func(c *Config) { c.Dns.Domains = &[]api.ForwardDomain{{Name: "a/b", Servers: &[]string{"10.0.0.7"}}} }},
		"an encrypted server by IP": {"dns encryptedForwarders 9.9.9.9", func(c *Config) {
			c.Dns.EncryptedForwarders = &[]api.EncryptedForwarder{{Name: "9.9.9.9", Addresses: &[]string{"9.9.9.9"}}}
		}},
		"a server with a comment": {"dns encryptedForwarders q.net addresses", func(c *Config) {
			c.Dns.EncryptedForwarders = &[]api.EncryptedForwarder{{Name: "q.net", Addresses: &[]string{"9.9.9.9 #x"}}}
		}},
		"a dynamic name without token": {"dynamicDns a.b password", func(c *Config) {
			c.DynamicDns = &[]api.DynamicDns{{Hostname: "a.b", Interface: "dsl", Provider: api.DynamicDnsProviderCloudflare}}
		}},
		"discovery on the internet":  {"mdns interfaces", func(c *Config) { c.Mdns = &api.Mdns{Interfaces: &[]string{"lan", "dsl"}} }},
		"discovery in one network":   {"mdns interfaces", func(c *Config) { c.Mdns = &api.Mdns{Interfaces: &[]string{"lan"}} }},
		"television to itself":       {"igmpProxy downstream", func(c *Config) { c.IgmpProxy = &api.IgmpProxy{Upstream: Ptr("lan"), Downstream: &[]string{"lan"}} }},
		"mail with an open password": {"alerts a security", alert(api.AlertTarget{Type: api.AlertTargetTypeEmail, Server: Ptr("m.x"), Sender: Ptr("a@b.c"), Recipients: &[]string{"a@b.c"}, Password: Ptr("p"), Security: Ptr(api.AlertTargetSecurityNone)})},
		"mail to a header":           {"alerts a recipients", alert(api.AlertTarget{Type: api.AlertTargetTypeEmail, Server: Ptr("m.x"), Sender: Ptr("a@b.c"), Recipients: &[]string{"x <a@b.c>"}})},
		"a webhook to a file":        {"alerts a url", alert(api.AlertTarget{Type: api.AlertTargetTypeWebhook, Url: Ptr("file:///etc/passwd")})},
	} {
		c := good()
		x.do(&c)
		found := false
		p := Validate(c)
		for _, q := range p {
			found = found || strings.Join(q.Path, " ") == x.path
		}
		if !found {
			t.Errorf("%s: want a problem at %q, got %+v", name, x.path, p)
		}
	}
}
