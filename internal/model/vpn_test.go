package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func vpnConfig() Config {
	c := Config{
		System: api.System{Hostname: "fw"},
		Users:  []api.User{{Name: "admin", Role: Ptr(api.RoleAdmin)}, {Name: "anna"}, {Name: "bob", Disabled: Ptr(true)}},
		Zones:  []api.Zone{{Name: "in", Interfaces: []string{"wg0"}, Access: &[]api.ZoneAccess{api.ZoneAccessHttps}}},
		Interfaces: []api.Interface{
			{Name: "wg0", Type: api.InterfaceTypeWireguard, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.8.0.1/24"}, Wireguard: &api.WireguardSettings{
				ListenPort: Ptr(51820),
				Peers: &[]api.WireguardPeer{
					{Name: "phone", User: Ptr("anna"), PublicKey: WireguardPublic(NewWireguardKey()), Networks: &[]string{"10.8.0.2/32"}},
					{Name: "branch", PublicKey: WireguardPublic(NewWireguardKey()), Networks: &[]string{"10.20.0.0/16"}, Endpoint: Ptr("branch.example.com:51820")},
				}}},
			{Name: "site0", Type: api.InterfaceTypeIpsec, Mode: api.InterfaceModeNone, Ipsec: &api.IpsecSettings{
				RemoteAddress: Ptr("198.51.100.7"), PresharedKey: Ptr("long enough"), RemoteNetworks: &[]string{"10.30.0.0/16"}}},
			{Name: "ike0", Type: api.InterfaceTypeIpsec, Mode: api.InterfaceModeNone, Ipsec: &api.IpsecSettings{
				Role: Ptr(api.IpsecSettingsRoleUsers), ServerName: Ptr("vpn.example.com"), AddressPool: Ptr("10.9.0.0/24"),
				Clients: &[]api.IpsecClient{{Name: "anna-mac", User: Ptr("anna")}}}},
		},
	}
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "ts0", Type: api.InterfaceTypeTailscale, Mode: api.InterfaceModeNone,
		Tailscale: &api.TailscaleSettings{Networks: &[]string{"192.168.1.0/24"}}})
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "cf0", Type: api.InterfaceTypeCloudflared, Mode: api.InterfaceModeStatic,
		Addresses: &[]string{"10.255.77.1/30"}, Cloudflared: &api.CloudflaredSettings{Token: Ptr("eyJhIjoiMSJ9")}})
	c.Zones = append(c.Zones, api.Zone{Name: "cloudflare", Interfaces: []string{"cf0"}, Access: &[]api.ZoneAccess{api.ZoneAccessDns}})
	Normalize(&c)
	MakeSecrets(&c)
	return c
}

func TestVPNChecks(t *testing.T) {
	if p := Validate(vpnConfig()); len(p) > 0 {
		t.Fatalf("problems in a good configuration: %+v", p)
	}
	type wg = *api.WireguardSettings
	type sec = *api.IpsecSettings
	peer := func(c *Config, n int) *api.WireguardPeer { return &(*c.Interfaces[0].Wireguard.Peers)[n] }
	for name, x := range map[string]struct {
		change func(c *Config)
		path   string
	}{
		"port of the DNS server": {func(c *Config) { c.Interfaces[0].Wireguard.ListenPort = Ptr(53) }, "wg0 wireguard listenPort"},
		"port of IPsec":          {func(c *Config) { c.Interfaces[0].Wireguard.ListenPort = Ptr(4500) }, "wg0 wireguard listenPort"},
		"broken key":             {func(c *Config) { c.Interfaces[0].Wireguard.PrivateKey = Ptr("abc") }, "wg0 wireguard privateKey"},
		"key with a second line": {func(c *Config) { peer(c, 0).PublicKey += "\nAllowedIPs = 0.0.0.0/0" }, "wg0 wireguard peers phone publicKey"},
		"own key":                {func(c *Config) { peer(c, 0).PublicKey = WireguardPublic(*c.Interfaces[0].Wireguard.PrivateKey) }, "wg0 wireguard peers phone publicKey"},
		"same key twice":         {func(c *Config) { peer(c, 1).PublicKey = peer(c, 0).PublicKey }, "wg0 wireguard peers branch publicKey"},
		"same network twice":     {func(c *Config) { peer(c, 1).Networks = &[]string{"10.8.0.2/32"} }, "wg0 wireguard peers branch networks"},
		"network with host part": {func(c *Config) { peer(c, 1).Networks = &[]string{"10.20.0.1/16"} }, "wg0 wireguard peers branch networks"},
		"endpoint without port":  {func(c *Config) { peer(c, 1).Endpoint = Ptr("branch.example.com") }, "wg0 wireguard peers branch endpoint"},
		"nobody starts":          {func(c *Config) { c.Interfaces[0].Wireguard.ListenPort = nil }, "wg0 wireguard peers phone endpoint"},
		"unknown user":           {func(c *Config) { peer(c, 0).User = Ptr("carl") }, "wg0 wireguard peers phone user"},
		"network of another VPN": {func(c *Config) { c.Interfaces[1].Ipsec.RemoteNetworks = &[]string{"10.20.0.0/16"} }, "site0 ipsec remoteNetworks"},
		"short secret":           {func(c *Config) { c.Interfaces[1].Ipsec.PresharedKey = Ptr("short") }, "site0 ipsec presharedKey"},
		"name needed":            {func(c *Config) { c.Interfaces[1].Ipsec.RemoteAddress = nil }, "site0 ipsec remoteId"},
		"address with more":      {func(c *Config) { c.Interfaces[1].Ipsec.RemoteAddress = Ptr("1.2.3.4 }") }, "site0 ipsec remoteAddress"},
		"small IPv6 pool":        {func(c *Config) { c.Interfaces[2].Ipsec.AddressPoolIpv6 = Ptr("fd00:9::/80") }, "ike0 ipsec addressPoolIpv6"},
		"own address in the IPv6 pool": {func(c *Config) {
			c.Interfaces[2].Ipsec.AddressPoolIpv6 = Ptr("fd00:9::/64")
			c.Interfaces[2].Addresses = &[]string{"10.9.0.1/24", "fd00:9::1:5/64"}
		}, "ike0 ipsec addressPoolIpv6"},
		"pool on a used network":  {func(c *Config) { c.Interfaces[2].Ipsec.AddressPool = Ptr("10.8.0.0/16") }, "ike0 ipsec addressPool"},
		"settings of other types": {func(c *Config) { c.Interfaces[1].Wireguard = wg(&api.WireguardSettings{}) }, "site0 wireguard"},
		"settings of other roles": {func(c *Config) { c.Interfaces[2].Ipsec.PresharedKey = Ptr("long enough") }, "ike0 ipsec presharedKey"},
		"two for users": {func(c *Config) {
			i := Clone(*c).Interfaces[2]
			i.Name, i.Ipsec.AddressPool = "ike1", Ptr("10.10.0.0/24")
			c.Interfaces = append(c.Interfaces, i)
		}, "ike1 ipsec role"},
		"port of Tailscale": {func(c *Config) { c.Interfaces[0].Wireguard.ListenPort = Ptr(TailscalePort) }, "wg0 wireguard listenPort"},
		"Tailscale server":  {func(c *Config) { c.Interfaces[3].Tailscale.ServerUrl = Ptr("headscale") }, "ts0 tailscale serverUrl"},
		"two Tailscale networks": {func(c *Config) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "ts1", Type: api.InterfaceTypeTailscale, Mode: api.InterfaceModeNone})
		}, "ts1"},
		"no room for cloudflared": {func(c *Config) { c.Interfaces[4].Addresses = &[]string{"10.255.77.1/32"} }, "cf0 addresses"},
		"token on two lines":      {func(c *Config) { c.Interfaces[4].Cloudflared.Token = Ptr("eyJhIjoiMSJ9\nx") }, "cf0 cloudflared token"},
		"client with a bad name":  {func(c *Config) { (*sec(c.Interfaces[2].Ipsec).Clients)[0].Name = "a b" }, "ike0 ipsec clients a b"},
	} {
		c := vpnConfig()
		x.change(&c)
		ps := Validate(c)
		if !slices.ContainsFunc(ps, func(p api.Problem) bool { return strings.Join(p.Path, " ") == "interfaces "+x.path }) {
			t.Errorf("%s: no problem at %q, but %+v", name, x.path, ps)
		}
	}
}

func TestMakeSecretsKeepsExisting(t *testing.T) {
	c := vpnConfig()
	key, password := *c.Interfaces[0].Wireguard.PrivateKey, *Clients(c.Interfaces[2])[0].Password
	if !wireguardKey(key) || len(password) < 20 {
		t.Fatalf("key %q, password %q", key, password)
	}
	if MakeSecrets(&c) || *c.Interfaces[0].Wireguard.PrivateKey != key || *Clients(c.Interfaces[2])[0].Password != password {
		t.Error("secrets were replaced")
	}
}

func TestMayConnect(t *testing.T) {
	c := vpnConfig()
	for _, x := range []struct {
		off  *bool
		end  *string
		user *string
		want bool
	}{{nil, nil, nil, true}, {Ptr(true), nil, nil, false}, {nil, nil, Ptr("anna"), true}, {nil, nil, Ptr("bob"), false}, {nil, nil, Ptr("gone"), false},
		{nil, Ptr("2020-01-01T00:00:00Z"), Ptr("anna"), false}, {nil, Ptr("2999-01-01T00:00:00Z"), Ptr("anna"), true}, {nil, Ptr("soon"), nil, false}} {
		if got := MayConnect(c, x.off, x.end, x.user); got != x.want {
			t.Errorf("user %q: %v", Str(x.user), got)
		}
	}
}

func TestCloudflaredAddress(t *testing.T) {
	for own, want := range map[string]string{"10.0.0.1/30": "10.0.0.2/30", "10.0.0.2/30": "10.0.0.1/30", "10.0.0.5/24": "10.0.0.6/24", "10.0.0.254/24": "10.0.0.253/24", "10.0.0.1/31": ""} {
		_, p, ok := CloudflaredAddress(api.Interface{Addresses: &[]string{own}})
		if ok != (want != "") || ok && p.String() != want {
			t.Errorf("%s: %s", own, p)
		}
	}
}

// Test vector of RFC 7748, section 6.1.
func TestWireguardPublic(t *testing.T) {
	if got := WireguardPublic("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="); got != "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=" {
		t.Error(got)
	}
}
