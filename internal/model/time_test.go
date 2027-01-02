package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestTimeSources(t *testing.T) {
	good := func() Config {
		return Config{System: api.System{Hostname: "fw"}, Ntp: api.Ntp{Servers: []string{"pool.ntp.org"}, Intercept: Ptr(true)},
			Interfaces: []api.Interface{{Name: "eth1", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.1.1/24"}},
				{Name: "eth2", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeNone}, {Name: "br0", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeDhcp}},
			Zones:    []api.Zone{{Name: "inside", Interfaces: []string{"eth1"}, Access: &[]api.ZoneAccess{api.ZoneAccessNtp, api.ZoneAccessHttps}}},
			TimeKeys: &[]api.TimeKey{{Id: "7", Type: api.TimeKeyTypeSha1, Secret: Ptr("HEX:00ff")}},
			TimeSources: &[]api.TimeSource{
				{Name: "office", Type: api.TimeSourceTypeServer, Address: Ptr("192.0.2.1"), Key: Ptr("7")},
				{Name: "nts", Type: api.TimeSourceTypeServer, Address: Ptr("time.example.com"), Nts: Ptr(true)},
				{Name: "roof", Type: api.TimeSourceTypeGps, Device: Ptr("/dev/serial/by-id/usb-u-blox_7-if00"), PulseDevice: Ptr("/dev/pps0"), OffsetMs: Ptr(120)},
				{Name: "host", Type: api.TimeSourceTypeClock, Device: Ptr("/dev/ptp0"), OffsetMs: Ptr(-37000)},
				{Name: "atom", Type: api.TimeSourceTypePulse, Device: Ptr("/dev/pps1")},
				{Name: "studio", Type: api.TimeSourceTypePtp, Interface: Ptr("eth2"), Transport: Ptr(api.PtpTransportEthernet)},
			},
			PtpServers: &[]api.PtpServer{{Interface: "eth1", PerSecond: Ptr(8)}, {Interface: "eth2", Transport: Ptr(api.PtpTransportEthernet), Disabled: Ptr(true)}}}
	}
	if p := Validate(good()); len(p) > 0 {
		t.Fatal(p)
	}
	for want, change := range map[string]func(c *Config, s []api.TimeSource){
		"timeSources office key":       func(c *Config, s []api.TimeSource) { s[0].Key = Ptr("8") },
		"timeSources nts key":          func(c *Config, s []api.TimeSource) { s[1].Key = Ptr("7") },
		"timeSources nts address":      func(c *Config, s []api.TimeSource) { s[1].Address = Ptr("Pool.ntp.org") },
		"timeSources office address":   func(c *Config, s []api.TimeSource) { s[0].Address = Ptr("a b") },
		"timeSources roof device":      func(c *Config, s []api.TimeSource) { s[2].Device = Ptr("/dev/../etc/passwd") },
		"timeSources roof nts":         func(c *Config, s []api.TimeSource) { s[2].Nts = Ptr(true) },
		"timeSources atom device":      func(c *Config, s []api.TimeSource) { s[4].Device = Ptr("/dev/pps0") },
		"timeSources atom":             func(c *Config, s []api.TimeSource) { c.Ntp.Servers = nil; l := s[4:5]; c.TimeSources = &l },
		"timeSources host offsetMs":    func(c *Config, s []api.TimeSource) { s[3].OffsetMs = Ptr(99999) },
		"timeSources roof type":        func(c *Config, s []api.TimeSource) { s[2].Domain = Ptr(1) },
		"timeSources studio device":    func(c *Config, s []api.TimeSource) { s[5].Device = Ptr("/dev/ptp1") },
		"timeSources studio domain":    func(c *Config, s []api.TimeSource) { s[5].Domain = Ptr(128) },
		"timeSources studio interface": func(c *Config, s []api.TimeSource) { s[5].Interface = Ptr("br0") },
		"timeSources studio transport": func(c *Config, s []api.TimeSource) { s[5].Transport = nil },
		"ptpServers eth1 perSecond":    func(c *Config, s []api.TimeSource) { (*c.PtpServers)[0].PerSecond = Ptr(3) },
		"ptpServers eth1 delay":        func(c *Config, s []api.TimeSource) { (*c.PtpServers)[0].Delay = Ptr(api.PtpDelay("x")) },
		"ptpServers eth1 transport": func(c *Config, s []api.TimeSource) {
			c.Interfaces[0].Ipv6Mode = Ptr(api.InterfaceIpv6ModeOff)
			(*c.PtpServers)[0].Transport = Ptr(api.PtpTransportIpv6)
		},
		"ptpServers eth2 interface": func(c *Config, s []api.TimeSource) { (*c.PtpServers)[1].Disabled = nil },
		"ptpServers eth9 interface": func(c *Config, s []api.TimeSource) { (*c.PtpServers)[0].Interface = "eth9" },
		"timeKeys 7 secret":         func(c *Config, s []api.TimeSource) { (*c.TimeKeys)[0].Secret = Ptr("HEX:0") },
		"timeKeys 70000": func(c *Config, s []api.TimeSource) {
			*c.TimeKeys = append(*c.TimeKeys, api.TimeKey{Id: "70000", Type: "md5", Secret: Ptr("x")})
		},
		"ntp certificate": func(c *Config, s []api.TimeSource) { c.Ntp.Certificate = Ptr("web") },
		"ntp intercept":   func(c *Config, s []api.TimeSource) { c.Zones[0].Access = nil },
	} {
		c := good()
		change(&c, *c.TimeSources)
		p := Validate(c)
		found := false
		for _, x := range p {
			found = found || strings.Join(x.Path, " ") == want
		}
		if !found {
			t.Errorf("no problem at %s: %v", want, p)
		}
	}
	c := good()
	if s := *MaskSecrets(c).TimeKeys; *s[0].Secret != SecretMask {
		t.Error("the secret shows")
	}
}
