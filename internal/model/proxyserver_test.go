package model_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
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

func bastionAt(port int) *api.Bastion {
	return &api.Bastion{Enabled: model.Ptr(true), From: &[]string{"inside"}, Port: &port}
}
