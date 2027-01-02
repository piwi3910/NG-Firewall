package model_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestProxyServer(t *testing.T) {
	c := engine.FirstConfig([]string{"a0", "b0"})
	c.Proxy = &api.ProxyServer{Enabled: model.Ptr(true), From: &[]string{"inside"}, BlockSites: &[]string{"example.com", "example.org/games", "*/ads/"}, BlockFiles: &[]string{"exe"}}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	for want, change := range map[string]func(c *model.Config){
		"proxy from: Choose the zones":  func(c *model.Config) { c.Proxy.From = nil },
		"proxy from: The internet":      func(c *model.Config) { c.Proxy.From = &[]string{"outside"} },
		"proxy from: There is no zone":  func(c *model.Config) { c.Proxy.From = &[]string{"nowhere"} },
		"proxy sources: There is no":    func(c *model.Config) { c.Proxy.Sources = &[]string{"nowhere"} },
		"proxy tag: There is no tag":    func(c *model.Config) { c.Proxy.Tag = model.Ptr("nothing") },
		"proxy httpPort: Use a port":    func(c *model.Config) { c.Proxy.HttpPort = model.Ptr(443) },
		"proxy socksPort: Use a port":   func(c *model.Config) { c.Proxy.SocksPort = model.Ptr(28021) },
		"proxy socksPort: http uses":    func(c *model.Config) { c.Proxy.SocksPort = model.Ptr(3128) },
		"proxy protocols: Choose":       func(c *model.Config) { c.Proxy.Protocols = &[]api.ProxyProtocol{"gopher"} },
		"proxy blockFiles: \".exe\"":    func(c *model.Config) { c.Proxy.BlockFiles = &[]string{".exe"} },
		"proxy blockSites: \"a b\"":     func(c *model.Config) { c.Proxy.BlockSites = &[]string{"a b"} },
		"proxy blockSites: \"*\"":       func(c *model.Config) { c.Proxy.BlockSites = &[]string{"*"} },
		"proxy httpPort: The SSH":       func(c *model.Config) { c.Bastion = bastionAt(3128) },
		"proxy enabled: The SSH bastio": func(c *model.Config) { c.Bastion = bastionAt(28030) },
	} {
		c := model.Clone(c)
		change(&c)
		p := model.Validate(c)
		if !slices.ContainsFunc(p, func(x api.Problem) bool { return strings.HasPrefix(strings.Join(x.Path, " ")+": "+x.Message, want) }) {
			t.Errorf("%s: %v", want, p)
		}
	}
	// A zone with the internet must not get in through a list that blocks it.
	d := model.Clone(c)
	d.Proxy.Enabled = nil
	if got := model.WithProxy(d); len(got.Zones[0].Interfaces) != len(c.Zones[0].Interfaces) {
		t.Error("the zone changed while the proxy is off")
	}
	on := model.WithProxy(c)
	i := slices.IndexFunc(on.Zones, func(z api.Zone) bool { return z.Name == "inside" })
	if l := on.Zones[i].Interfaces; !slices.Contains(l, model.ProxyInterface("inside")) || slices.Contains(model.WithoutProxy(l), model.ProxyInterface("inside")) || len(c.Zones[i].Interfaces) == len(l) {
		t.Errorf("got %v", l)
	}
}

func TestBeforeProxy(t *testing.T) {
	c := engine.FirstConfig([]string{"a0", "b0", "b1"})
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "b9", Addresses: &[]string{"192.0.2.1/24"}})
	i := slices.IndexFunc(c.Zones, func(z api.Zone) bool { return z.Name == "inside" })
	c.Zones[i].Interfaces = append(c.Zones[i].Interfaces, "b9")
	c.Proxy = &api.ProxyServer{Enabled: model.Ptr(true), From: &[]string{"inside"}}
	px := model.ProxyInterface("inside")
	for _, x := range [][3]string{{"a0", "192.0.2.5", "a0"}, {px, "192.0.2.5", "b9"}, {px, "198.51.100.1", c.Zones[i].Interfaces[0]}} {
		if got := model.BeforeProxy(c, x[0], x[1]); got != x[2] {
			t.Errorf("%v: %s", x, got)
		}
	}
}

func bastionAt(port int) *api.Bastion {
	return &api.Bastion{Enabled: model.Ptr(true), From: &[]string{"inside"}, Port: &port}
}
