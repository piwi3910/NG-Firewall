package wifi

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// card is one such as the MT7922: three bands, one network at a time.
func card() Card {
	five := Band{Name: Band5, HT: 1<<5 | 1<<6, VHT: 2 | 1<<2 | 1<<5, HE: true}
	for _, n := range []int{36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165} {
		five.Channels = append(five.Channels, Channel{Number: n, Radar: n >= 52 && n <= 64, NoPlus: n == 165})
	}
	two := Band{Name: Band2, HT: 1<<1 | 1<<5}
	for n := 1; n <= 13; n++ {
		two.Channels = append(two.Channels, Channel{Number: n, NoMinus: n < 5, NoPlus: n > 9})
	}
	return Card{AP: true, Client: true, Networks: 1, Country: "BE", Bands: []Band{two, five}}
}

func plan(band string, channel, width int, security string) Plan {
	return Plan{Interface: "wlan0", AccessPoint: true, Country: "BE", Band: band, Channel: channel, Width: width,
		Networks: []Network{{Interface: "wlan0", SSID: "Home", Security: security, Password: "a good password"}}}
}

func TestAccessPointFitsTheCard(t *testing.T) {
	for _, x := range []struct {
		plan          Plan
		width, center int
		plus          bool
	}{
		{plan(Band5, 36, 80, Mixed), 80, 42, true},
		{plan(Band5, 40, 80, Mixed), 80, 42, false},
		{plan(Band5, 44, 40, Mixed), 40, 46, true},
		{plan(Band5, 153, 80, Mixed), 80, 155, false},
		{plan(Band5, 165, 80, Mixed), 20, 165, false}, // nothing beside it
		{plan(Band2, 6, 40, Mixed), 40, 8, true},
		{plan(Band2, 11, 40, Mixed), 40, 9, false},
	} {
		s, err := card().place(x.plan)
		if err != nil || s.width != x.width || s.width > 20 && (s.center != x.center || s.plus != x.plus) {
			t.Errorf("%s/%d/%d: %+v %v", x.plan.Band, x.plan.Channel, x.plan.Width, s, err)
		}
	}
	two := plan(Band5, 36, 80, Mixed)
	two.Networks = append(two.Networks, two.Networks[0])
	client := card()
	client.AP = false
	for want, f := range map[string]func() error{
		"radar":                        func() error { _, err := card().place(plan(Band5, 52, 80, Mixed)); return err },
		"no 6 GHz":                     func() error { _, err := card().place(plan(Band6, 37, 80, WPA3)); return err },
		"no channel 100":               func() error { _, err := card().place(plan(Band5, 100, 80, Mixed)); return err },
		"only one network at a time":   func() error { _, err := card().place(two); return err },
		"can only be a client":         func() error { _, err := client.place(plan(Band5, 36, 80, Mixed)); return err },
		"It can use 36, 40, 44, 48, 1": func() error { _, err := card().place(plan(Band5, 60, 80, Mixed)); return err },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestRefusesNamesTheMissingCountry(t *testing.T) {
	quiet := Channel{Number: 36, ListenOnly: true}
	for country, want := range map[string]string{"00": "without the rules of a country", "BE": "only for clients in this country"} {
		x := card()
		x.Country = country
		if why := x.Refuses(quiet); !strings.Contains(why, want) {
			t.Errorf("%s: %q", country, why)
		}
	}
	x := card()
	x.Country = "00"
	if why := x.Refuses(Channel{Number: 1}); why != "" {
		t.Errorf("allowed everywhere: %q", why)
	}
}

func TestHostapd(t *testing.T) {
	p := plan(Band5, 36, 80, Mixed)
	p.Networks[0].SSID, p.Networks[0].Bridge, p.Networks[0].Isolate = "a\nb", "br0", true
	s, err := card().hostapd(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ssid2=610a62\n", "bridge=br0\n", "ap_isolate=1\n", "wpa_key_mgmt=WPA-PSK WPA-PSK-SHA256 SAE\n", "vht_oper_centr_freq_seg0_idx=42\n", "country_code=BE\n", "wpa_passphrase=a good password\n"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	p = plan(Band5, 36, 80, Open)
	if s, _ := card().hostapd(p); strings.Contains(s, "wpa=") || strings.Contains(s, "passphrase") {
		t.Error(s)
	}
}

func TestSupplicant(t *testing.T) {
	p := Plan{Interface: "wlan0", Networks: []Network{{SSID: "Hotel", Security: WPA3, Password: `say "hi" now`, Hidden: true}}}
	s := supplicant(p)
	for _, want := range []string{"ssid=486f74656c\n", "key_mgmt=SAE\n", "ieee80211w=2\n", "scan_ssid=1\n", `psk="say "hi" now"` + "\n"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "country") {
		t.Error("a country that nobody chose")
	}
}

func TestElements(t *testing.T) {
	rsn := func(kinds ...byte) []byte {
		b := []byte{1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, byte(len(kinds)), 0}
		for _, k := range kinds {
			b = append(b, 0, 0x0f, 0xac, k)
		}
		return append([]byte{48, byte(len(b))}, b...)
	}
	name := []byte{0, 4, 'H', 'o', 'm', 'e'}
	for want, b := range map[string][]byte{
		Mixed: rsn(2, 8), WPA3: rsn(8), WPA2: rsn(2), Accounts: rsn(1, 5),
		"wep": nil, "wpa": {221, 4, 0, 0x50, 0xf2, 1},
	} {
		if ssid, got := elements(append(append([]byte{}, name...), b...), true); ssid != "Home" || got != want {
			t.Errorf("%s: %s %s", want, ssid, got)
		}
	}
	// Anybody nearby can send these, so broken ones must do no harm.
	whole := append(append([]byte{}, name...), rsn(2, 8)...)
	for n := range whole {
		elements(whole[:n], true)
		short := append([]byte{}, whole[:n]...)
		if n > 7 {
			short[7] = byte(n - 8)
		}
		elements(short, false)
	}
}

func TestTogether(t *testing.T) {
	limit := func(most uint32, kinds ...uint16) attr {
		var types []attr
		for _, k := range kinds {
			types = append(types, attr{k, nil})
		}
		return attr{1, pack([]attr{u32(unix.NL80211_IFACE_LIMIT_MAX, most), {unix.NL80211_IFACE_LIMIT_TYPES, pack(types)}})}
	}
	read := func(total, channels uint32, limits ...attr) Card {
		x := Card{AP: true, Client: true, Networks: 1}
		x.combination(parse(pack([]attr{{unix.NL80211_IFACE_COMB_LIMITS, pack(limits)}, u32(unix.NL80211_IFACE_COMB_MAXNUM, total), u32(unix.NL80211_IFACE_COMB_NUM_CHANNELS, channels)})))
		return x
	}
	const station, ap = unix.NL80211_IFTYPE_STATION, unix.NL80211_IFTYPE_AP
	for name, c := range map[string]struct {
		x              Card
		most, channels int
	}{
		"MT7922":                      {read(4, 1, limit(4, station), limit(1, ap)), 1, 1},
		"MT7922, two channels":        {read(2, 2, limit(2, station), limit(1, ap)), 1, 2},
		"one limit for both":          {read(8, 1, limit(8, station, ap)), 7, 1},
		"only one, station or ap":     {read(1, 1, limit(1, station, ap)), 0, 0},
		"access points by themselves": {read(4, 1, limit(4, ap)), 0, 0},
	} {
		if got := c.x.together(1).channels; got != c.channels || c.x.most() != c.most {
			t.Errorf("%s: %d channels, %d networks", name, got, c.x.most())
		}
	}
}

func TestLacks(t *testing.T) {
	x := card()
	x.Interfaces = []Interface{{Name: "wlan0"}}
	x.pairs = []pair{{1, 1}}
	ap, client := model.Ptr(api.WifiSettingsRoleAccessPoint), model.Ptr(api.WifiSettingsRoleClient)
	for _, c := range []struct {
		name string
		want string
		card func(x *Card)
		set  func(c *model.Config)
	}{
		{name: "fits"},
		{name: "second network", want: "guests.parent", set: func(c *model.Config) { c.Interfaces[1].Wifi.Role = ap }},
		{name: "not both", want: "up.parent", card: func(x *Card) { x.pairs = nil }},
		{name: "bridge", want: "guests.wifi.fourAddress", set: func(c *model.Config) { c.Interfaces[1].Wifi.FourAddress = model.Ptr(true) }},
		{name: "no 6 GHz", want: "wlan0.wifi.band", set: func(c *model.Config) { c.Interfaces[0].Wifi.Band = model.Ptr(api.WifiSettingsBandN6) }},
		{name: "radar", want: "wlan0.wifi.channel", set: func(c *model.Config) { c.Interfaces[0].Wifi.Channel = model.Ptr(52) }},
		{name: "another country", set: func(c *model.Config) {
			c.Interfaces[0].Wifi.Channel, c.Interfaces[0].Wifi.Country = model.Ptr(165), model.Ptr(api.Country("US"))
		}},
		{name: "too wide", want: "wlan0.wifi.width", set: func(c *model.Config) {
			c.Interfaces[0].Wifi.Band, c.Interfaces[0].Wifi.Width = model.Ptr(api.WifiSettingsBandN24), model.Ptr(api.WifiSettingsWidth(80))
		}},
		{name: "only a client", want: "wlan0.wifi.role", card: func(x *Card) { x.AP = false }},
		{name: "no card", want: "other.name", set: func(c *model.Config) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "other", Type: api.InterfaceTypeWifi})
		}},
	} {
		x := x
		if c.card != nil {
			c.card(&x)
		}
		conf := model.Config{Interfaces: []api.Interface{
			{Name: "wlan0", Type: api.InterfaceTypeWifi, Wifi: &api.WifiSettings{Role: ap, Country: model.Ptr(api.Country("BE"))}},
			{Name: "guests", Type: api.InterfaceTypeWifi, Parent: model.Ptr("wlan0"), Wifi: &api.WifiSettings{Role: client}},
		}}
		if c.name == "not both" {
			conf.Interfaces[1].Name = "up"
		}
		if c.set != nil {
			c.set(&conf)
		}
		got := []string{}
		for _, p := range lacks(conf, []Card{x}, true, func(Card) bool { return false }) {
			got = append(got, strings.Join(p.Path[1:], "."))
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestRemoteAccounts(t *testing.T) {
	p := plan(Band5, 36, 80, Accounts)
	p.Networks[0].Identifier = "fw"
	p.Networks[0].Servers = []Server{{Address: "192.0.2.1", Port: 1812, Secret: "a", Accounting: 1813}, {Address: "2001:db8::1", Port: 1645, Secret: "b"}}
	s, err := card().hostapd(p)
	if err != nil {
		t.Fatal(err)
	}
	// The order is the order in which hostapd asks.
	want := "auth_server_addr=192.0.2.1\nauth_server_port=1812\nauth_server_shared_secret=a\nacct_server_addr=192.0.2.1\nacct_server_port=1813\nacct_server_shared_secret=a\nauth_server_addr=2001:db8::1\nauth_server_port=1645\nauth_server_shared_secret=b\n"
	if !strings.Contains(s, want) || strings.Contains(s, "127.0.0.1") || !strings.Contains(s, "nas_identifier=fw\n") || !strings.Contains(s, "wpa_key_mgmt=WPA-EAP WPA-EAP-SHA256\n") {
		t.Error(s)
	}
}
