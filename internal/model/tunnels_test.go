package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func tunnelConfig() Config {
	dns := &[]api.ZoneAccess{api.ZoneAccessDns}
	c := Config{
		System: api.System{Hostname: "fw"},
		Interfaces: []api.Interface{
			{Name: "pg0", Type: api.InterfaceTypePangolin, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.255.78.1/30"},
				Pangolin: &api.PangolinSettings{Endpoint: Ptr("https://pangolin.example.com"), SiteId: Ptr("h0pr2xk9vq1m4zt"), Secret: Ptr("k3v9x2m8q1w7e5r4")}},
			{Name: "ng0", Type: api.InterfaceTypeNgrok, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.255.79.1/30"},
				Ngrok: &api.NgrokSettings{Authtoken: Ptr("2abcDEF_123456"), Endpoints: &[]api.NgrokEndpoint{
					{Name: "shop", Url: Ptr("https://shop.example.com"), Address: "192.168.1.10", Port: 80},
					{Name: "ssh", Protocol: Ptr(api.NgrokEndpointProtocolTcp), Address: "192.168.1.11", Port: 22},
				}}},
			{Name: "zt0", Type: api.InterfaceTypeZerotier, Mode: api.InterfaceModeNone,
				Zerotier: &api.ZerotierSettings{NetworkId: Ptr("8056c2e21c000001"), Networks: &[]string{"10.147.17.0/24"}}},
		},
		Zones: []api.Zone{{Name: "published", Interfaces: []string{"pg0", "ng0"}, Access: dns}, {Name: "overlay", Interfaces: []string{"zt0"}, Access: &[]api.ZoneAccess{api.ZoneAccessHttps}}},
	}
	Normalize(&c)
	return c
}

func TestTunnelChecks(t *testing.T) {
	if p := Validate(tunnelConfig()); len(p) > 0 {
		t.Fatalf("problems in a good configuration: %+v", p)
	}
	endpoint := func(c *Config, n int) *api.NgrokEndpoint { return &(*c.Interfaces[1].Ngrok.Endpoints)[n] }
	again := func(c *Config, n int, name string) *api.Interface {
		i := Clone(*c).Interfaces[n]
		i.Name = name
		c.Interfaces = append(c.Interfaces, i)
		return &c.Interfaces[len(c.Interfaces)-1]
	}
	for name, x := range map[string]struct {
		change func(c *Config)
		path   string
	}{
		"secret without TLS":   {func(c *Config) { c.Interfaces[0].Pangolin.Endpoint = Ptr("http://pangolin.example.com") }, "interfaces pg0 pangolin endpoint"},
		"endpoint with a path": {func(c *Config) { c.Interfaces[0].Pangolin.Endpoint = Ptr("https://pangolin.example.com/x") }, "interfaces pg0 pangolin endpoint"},
		"no site":              {func(c *Config) { c.Interfaces[0].Pangolin.SiteId = nil }, "interfaces pg0 pangolin siteId"},
		"secret on two lines":  {func(c *Config) { c.Interfaces[0].Pangolin.Secret = Ptr("k3v9x2m8q1w7\ne5r4") }, "interfaces pg0 pangolin secret"},
		"two sites":            {func(c *Config) { again(c, 0, "pg1").Addresses = &[]string{"10.255.80.1/30"} }, "interfaces pg1"},
		"no room for Newt":     {func(c *Config) { c.Interfaces[0].Addresses = &[]string{"10.255.78.1/32"} }, "interfaces pg0 addresses"},
		"no DNS":               {func(c *Config) { c.Zones[0].Access = nil }, "zones published access"},
		"no authtoken":         {func(c *Config) { c.Interfaces[1].Ngrok.Authtoken = Ptr("") }, "interfaces ng0 ngrok authtoken"},
		"two agents":           {func(c *Config) { again(c, 1, "ng1").Addresses = &[]string{"10.255.80.1/30"} }, "interfaces ng1"},
		"URL of another kind":  {func(c *Config) { endpoint(c, 0).Url = Ptr("tcp://1.tcp.ngrok.io:12345") }, "interfaces ng0 ngrok endpoints shop url"},
		"TCP without a port":   {func(c *Config) { endpoint(c, 1).Url = Ptr("tcp://1.tcp.ngrok.io") }, "interfaces ng0 ngrok endpoints ssh url"},
		"same URL twice":       {func(c *Config) { endpoint(c, 1).Protocol, endpoint(c, 1).Url = nil, Ptr("https://SHOP.example.com") }, "interfaces ng0 ngrok endpoints ssh url"},
		"no upstream":          {func(c *Config) { endpoint(c, 0).Address = "" }, "interfaces ng0 ngrok endpoints shop address"},
		"no upstream port":     {func(c *Config) { endpoint(c, 0).Port = 0 }, "interfaces ng0 ngrok endpoints shop port"},
		"same name twice":      {func(c *Config) { endpoint(c, 1).Name = "shop" }, "interfaces ng0 ngrok endpoints shop"},
		"short network ID":     {func(c *Config) { c.Interfaces[2].Zerotier.NetworkId = Ptr("8056c2e21c") }, "interfaces zt0 zerotier networkId"},
		"same network twice":   {func(c *Config) { again(c, 2, "zt1").Zerotier.Networks = &[]string{"10.148.0.0/16"} }, "interfaces zt1 zerotier networkId"},
		"nothing accepted":     {func(c *Config) { c.Interfaces[2].Zerotier.Networks = nil }, "interfaces zt0 zerotier networks"},
		"everything accepted":  {func(c *Config) { c.Interfaces[2].Zerotier.Networks = &[]string{"0.0.0.0/0"} }, "interfaces zt0 zerotier networks"},
		"too much accepted": {func(c *Config) {
			c.Interfaces[2].Zerotier.Networks = Ptr(slices.Repeat([]string{"2001:db8:1234:5678::/64"}, 41))
		}, "interfaces zt0 zerotier networks"},
		"fixed ZeroTier address": {func(c *Config) { c.Interfaces[2].Mode = api.InterfaceModeStatic }, "interfaces zt0 mode"},
		"route over ZeroTier": {func(c *Config) {
			c.Routes = append(c.Routes, api.Route{Destination: "10.99.0.0/16", Interface: Ptr("zt0")})
		}, "routes 10.99.0.0/16 interface"},
		"settings of another type": {func(c *Config) { c.Interfaces[0].Zerotier = &api.ZerotierSettings{} }, "interfaces pg0 zerotier"},
	} {
		c := tunnelConfig()
		x.change(&c)
		ps := Validate(c)
		if !slices.ContainsFunc(ps, func(p api.Problem) bool { return strings.Join(p.Path, " ") == x.path }) {
			t.Errorf("%s: no problem at %q, but %+v", name, x.path, ps)
		}
	}
	// Several networks work, unlike several of the others.
	c := tunnelConfig()
	z := again(&c, 2, "zt1")
	z.Zerotier.NetworkId, z.Zerotier.Networks = Ptr("8056c2e21c000002"), &[]string{"10.148.0.0/16"}
	if p := Validate(c); len(p) > 0 {
		t.Errorf("two ZeroTier networks: %+v", p)
	}
}
