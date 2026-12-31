package wifi

import (
	"strings"
	"testing"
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
