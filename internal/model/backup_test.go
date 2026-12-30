package model

import (
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func TestBackupMistakes(t *testing.T) {
	none, static := api.InterfaceModeNone, api.InterfaceModeStatic
	good := func() Config {
		c := Config{
			System: api.System{Hostname: "fw"},
			Interfaces: []api.Interface{
				{Name: "eth0", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeDhcp, Lldp: Ptr(true)},
				{Name: "eth1", Type: api.InterfaceTypeEthernet, Mode: static, Addresses: &[]string{"10.0.0.1/24"}},
				{Name: "wwan0", Type: api.InterfaceTypeMobile, Mode: none, Username: Ptr("u"), Mobile: &api.MobileSettings{Apn: Ptr("web.example"), Pin: Ptr("0000"), Monitor: Ptr("main")}},
			},
			Zones: []api.Zone{{Name: "in", Interfaces: []string{"eth1"}, Access: &[]api.ZoneAccess{"https"}}},
			Monitors: &[]api.Monitor{{Name: "main", Type: api.MonitorTypePing, Target: "9.9.9.9", Interface: Ptr("eth0")},
				{Name: "power", Type: api.MonitorTypeUps}, {Name: "any", Type: api.MonitorTypePing, Target: "9.9.9.9"}},
			Ups:          &api.Ups{Connection: Ptr(api.UpsConnectionUsb)},
			Actions:      &[]api.Action{{Name: "redial", Type: api.ActionTypeReconnect, Interface: Ptr("wwan0")}},
			Devices:      []api.Device{{Name: "tv", Macs: &[]string{"02:00:00:00:00:01"}}},
			DeviceLimits: &[]api.DeviceLimit{{Name: "slow", Devices: &[]string{"tv"}, With: &[]string{"in"}, DownloadMbit: Ptr(5)}},
		}
		Normalize(&c)
		return c
	}
	if p := Validate(good()); len(p) > 0 {
		t.Fatalf("%+v", p)
	}
	limit := func(f func(*api.DeviceLimit)) func(*Config) { return func(c *Config) { f(&(*c.DeviceLimits)[0]) } }
	for name, x := range map[string]struct {
		change func(*Config)
		path   string
	}{
		"address": {func(c *Config) { c.Interfaces[2].Mode = api.InterfaceModeDhcp }, "interfaces/wwan0/mode"},
		"in a bridge": {func(c *Config) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "br0", Type: api.InterfaceTypeBridge, Mode: none, Members: &[]string{"wwan0"}})
		}, "interfaces/br0/members"},
		"apn":             {func(c *Config) { c.Interfaces[2].Mobile.Apn = Ptr("a b") }, "interfaces/wwan0/mobile/apn"},
		"pin":             {func(c *Config) { c.Interfaces[2].Mobile.Pin = Ptr("12") }, "interfaces/wwan0/mobile/pin"},
		"free monitor":    {func(c *Config) { c.Interfaces[2].Mobile.Monitor = Ptr("any") }, "interfaces/wwan0/mobile/monitor"},
		"unknown monitor": {func(c *Config) { c.Interfaces[2].Mobile.Monitor = Ptr("x") }, "interfaces/wwan0/mobile/monitor"},
		"line on demand": {func(c *Config) {
			c.Interfaces[2].Mobile.OnDemand = Ptr(true)
			c.Sdwan = &api.Sdwan{Lines: &[]api.SdwanLine{{Name: "lte", Interface: "wwan0", Number: Ptr(1)}}}
		}, "sdwan/lines/lte/interface"},
		"not mobile": {func(c *Config) { c.Interfaces[1].Mobile = &api.MobileSettings{Apn: Ptr("x")} }, "interfaces/eth1/mobile"},
		"lldp":       {func(c *Config) { c.Interfaces[2].Lldp = Ptr(true) }, "interfaces/wwan0/lldp"},
		"no UPS":     {func(c *Config) { c.Ups = nil }, "monitors/power/type"},
		"UPS server": {func(c *Config) { c.Ups.Connection = Ptr(api.UpsConnectionNetwork) }, "ups/server"},
		"UPS port":   {func(c *Config) { c.Ups = &api.Ups{Connection: Ptr(api.UpsConnectionNetwork), Server: Ptr("nas:99999")} }, "ups/server"},
		"UPS password": {func(c *Config) {
			c.Ups = &api.Ups{Connection: Ptr(api.UpsConnectionNetwork), Server: Ptr("nas"), Username: Ptr("u")}
		}, "ups/username"},
		"UPS percent":      {func(c *Config) { c.Ups.ShutdownPercent = Ptr(99) }, "ups/shutdownPercent"},
		"UPS driver":       {func(c *Config) { c.Ups.Driver = Ptr(api.UpsDriver("x\n")) }, "ups/driver"},
		"limit on nothing": {limit(func(l *api.DeviceLimit) { l.Devices = nil }), "deviceLimits/slow"},
		"limit of nothing": {limit(func(l *api.DeviceLimit) { l.DownloadMbit = nil }), "deviceLimits/slow/downloadMbit"},
		"limit zone":       {limit(func(l *api.DeviceLimit) { l.Zones = &[]string{"x"} }), "deviceLimits/slow/zones"},
	} {
		c := good()
		x.change(&c)
		found := false
		for _, p := range Validate(c) {
			found = found || strings.Join(p.Path, "/") == x.path
		}
		if !found {
			t.Errorf("%s: no problem at %s in %+v", name, x.path, Validate(c))
		}
	}
}
