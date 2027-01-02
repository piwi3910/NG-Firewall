package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestRadius(t *testing.T) {
	good := func() Config {
		return Config{
			Zones:           []api.Zone{{Name: "inside", Interfaces: []string{}}},
			Users:           []api.User{{Name: "anna"}},
			Radius:          &api.Radius{Enabled: Ptr(true), From: &[]string{"inside"}},
			RadiusClients:   &[]api.RadiusClient{{Name: "ap", Address: "192.168.1.10", Secret: Ptr("a-secret-of-16-and-more")}, {Name: "rest", Address: "192.168.1.0/28", Secret: Ptr("another-secret-of-16")}},
			NetworkAccounts: &[]api.NetworkAccount{{Name: "anna@home", User: Ptr("anna"), Password: Ptr("grüße aus Dubai"), Vlan: Ptr(20)}},
			Devices:         []api.Device{{Name: "printer", Macs: &[]string{"00:11:22:33:44:55"}, Admit: Ptr(true)}},
		}
	}
	about := func(c Config) (out []string) {
		for _, p := range Validate(c) {
			if strings.HasPrefix(p.Path[0], "radius") || p.Path[0] == "networkAccounts" || p.Path[0] == "devices" {
				out = append(out, strings.Join(p.Path, "."))
			}
		}
		return out
	}
	if got := about(good()); len(got) > 0 {
		t.Error(got)
	}
	for want, change := range map[string]func(*Config){
		"radius.from":                        func(c *Config) { c.Radius.From = nil },
		"radiusClients.ap.address":           func(c *Config) { (*c.RadiusClients)[0].Address = "ap.example.com" },
		"radiusClients.rest.address":         func(c *Config) { (*c.RadiusClients)[1].Address = "192.168.1.10/32" },
		"radiusClients.ap.secret":            func(c *Config) { (*c.RadiusClients)[0].Secret = Ptr("quote'in-the-secret") },
		"networkAccounts.anna@home.user":     func(c *Config) { c.Users = nil },
		"networkAccounts.anna@home.password": func(c *Config) { (*c.NetworkAccounts)[0].Password = nil },
		"networkAccounts.anna@home.expires":  func(c *Config) { (*c.NetworkAccounts)[0].Expires = Ptr("tomorrow") },
		"networkAccounts.DEFAULT.name":       func(c *Config) { (*c.NetworkAccounts)[0].Name = "DEFAULT" },
		"networkAccounts.anna@home.vlan":     func(c *Config) { (*c.NetworkAccounts)[0].Vlan = Ptr(4095) },
		"devices.printer.macs":               func(c *Config) { c.Devices[0].Macs, c.Devices[0].Addresses = nil, &[]string{"192.0.2.1"} },
	} {
		c := good()
		change(&c)
		if got := about(c); len(got) != 1 || got[0] != want {
			t.Errorf("%s: %v", want, got)
		}
	}
}
