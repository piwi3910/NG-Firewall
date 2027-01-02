package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestWifi(t *testing.T) {
	good := func() Config {
		ap := Ptr(api.WifiSettingsRoleAccessPoint)
		return Config{
			Interfaces: []api.Interface{
				{Name: "wlan0", Type: api.InterfaceTypeWifi, Mode: api.InterfaceModeNone, Password: Ptr("a good password"), Wifi: &api.WifiSettings{Role: ap, Ssid: Ptr("Home"), Country: Ptr(api.Country("BE"))}},
				{Name: "guests", Type: api.InterfaceTypeWifi, Mode: api.InterfaceModeNone, Parent: Ptr("wlan0"), Wifi: &api.WifiSettings{Role: ap, Ssid: Ptr("Guests"), Security: Ptr(api.WifiSettingsSecurityOpen)}},
				{Name: "wlan1", Type: api.InterfaceTypeWifi, Mode: api.InterfaceModeDhcp, Password: Ptr("another password"), Wifi: &api.WifiSettings{Role: Ptr(api.WifiSettingsRoleClient), Ssid: Ptr("Hotel")}},
				{Name: "wlan2", Type: api.InterfaceTypeWifi, Mode: api.InterfaceModeNone},
				{Name: "br0", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeNone, Members: &[]string{"wlan0"}},
			},
		}
	}
	about := func(c Config) (out []string) {
		for _, p := range Validate(c) {
			if p.Path[0] == "interfaces" {
				out = append(out, strings.Join(p.Path[1:], "."))
			}
		}
		return out
	}
	if got := about(good()); len(got) > 0 {
		t.Error(got)
	}
	for _, x := range []struct {
		want   string
		change func(i []api.Interface)
	}{
		{"wlan0.wifi.country", func(i []api.Interface) { i[0].Wifi.Country = nil }},
		{"wlan0.wifi.ssid", func(i []api.Interface) { i[0].Wifi.Ssid = Ptr(strings.Repeat("ü", 17)) }},
		{"wlan0.password", func(i []api.Interface) { i[0].Password = Ptr("short") }},
		{"wlan0.password", func(i []api.Interface) { i[0].Password = Ptr("grüße aus Dubai") }},
		{"wlan0.wifi.channel", func(i []api.Interface) { i[0].Wifi.Channel = Ptr(38) }},
		{"wlan0.wifi.security", func(i []api.Interface) { i[0].Wifi.Band = Ptr(api.WifiSettingsBandN6) }},
		{"wlan0.wifi.width", func(i []api.Interface) {
			i[0].Wifi.Band, i[0].Wifi.Width = Ptr(api.WifiSettingsBandN24), Ptr(api.WifiSettingsWidth(80))
		}},
		{"wlan0.wifi.fourAddress", func(i []api.Interface) { i[0].Wifi.FourAddress = Ptr(true) }},
		{"guests.password", func(i []api.Interface) { i[1].Password = Ptr("not needed here") }},
		{"guests.wifi", func(i []api.Interface) { i[1].Wifi.Channel = Ptr(6) }},
		{"guests.parent", func(i []api.Interface) { i[1].Parent = Ptr("wlan1") }},
		{"guests.wifi.security", func(i []api.Interface) { i[1].Wifi.Security = Ptr(api.WifiSettingsSecurityAccounts) }},
		{"wlan1.wifi", func(i []api.Interface) { i[2].Wifi.Channel = Ptr(6) }},
		{"wlan1.wifi.security", func(i []api.Interface) {
			i[2].Wifi.Security, i[2].Password = Ptr(api.WifiSettingsSecurityAccounts), nil
		}},
		{"wlan1.wifi.fourAddress", func(i []api.Interface) {
			i[2].Mode = api.InterfaceModeNone
			i[4].Members = &[]string{"wlan0", "wlan1"}
		}},
		{"wlan1.parent", func(i []api.Interface) { i[2].Parent = Ptr("guests") }},
		{"wlan2.parent", func(i []api.Interface) {
			i[2].Parent, i[3].Parent, i[3].Password, i[3].Wifi = Ptr("wlan0"), Ptr("wlan0"), Ptr("one more password"), Ptr(*i[2].Wifi)
		}},
		{"wlan2.wifi.role", func(i []api.Interface) { i[3].Password = Ptr("for what purpose") }},
		{"br0.wifi", func(i []api.Interface) { i[4].Wifi = &api.WifiSettings{Ssid: Ptr("x")} }},
	} {
		c := good()
		x.change(c.Interfaces)
		if got := about(c); len(got) != 1 || got[0] != x.want {
			t.Errorf("%s: %v", x.want, got)
		}
	}
}
