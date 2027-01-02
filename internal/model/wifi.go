package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Wifi returns the Wi-Fi settings of i, never nil.
func Wifi(i api.Interface) api.WifiSettings {
	if i.Wifi == nil {
		return api.WifiSettings{}
	}
	return *i.Wifi
}

// WifiCard names the card that carries a Wi-Fi interface.
func WifiCard(i api.Interface) string {
	if p := Str(i.Parent); p != "" {
		return p
	}
	return i.Name
}

// WifiClient reports whether i joins a network of others.
func WifiClient(i api.Interface) bool {
	r := Wifi(i).Role
	return i.Type == api.InterfaceTypeWifi && r != nil && *r == api.WifiSettingsRoleClient
}

// WifiAccessPoint reports whether i is a network that devices join.
func WifiAccessPoint(i api.Interface) bool {
	r := Wifi(i).Role
	return i.Type == api.InterfaceTypeWifi && r != nil && *r == api.WifiSettingsRoleAccessPoint
}

// WifiSecurity returns how devices join the network of i.
func WifiSecurity(i api.Interface) api.WifiSettingsSecurity {
	if s := Wifi(i).Security; s != nil {
		return *s
	}
	return api.WifiSettingsSecurityWpa2Wpa3
}

// WifiAccounts reports whether a network of ours asks the built-in RADIUS server who may join.
func WifiAccounts(c Config) bool {
	return slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool {
		_, remote := WifiRemote(c, i)
		return WifiAccessPoint(i) && WifiSecurity(i) == api.WifiSettingsSecurityAccounts && !remote
	})
}

// WifiChannel returns the band, channel and width of an access point.
func WifiChannel(w api.WifiSettings) (band api.WifiSettingsBand, channel, width int) {
	band = api.WifiSettingsBandN5
	if w.Band != nil {
		band = *w.Band
	}
	channel, width = Int(w.Channel), 80
	if band == api.WifiSettingsBandN24 {
		width = 20
	}
	if w.Width != nil {
		width = int(*w.Width)
	}
	if channel == 0 {
		channel = map[api.WifiSettingsBand]int{api.WifiSettingsBandN24: 6, api.WifiSettingsBandN5: 36, api.WifiSettingsBandN6: 37}[band]
	}
	return band, channel, width
}

func (v *checker) wifi() {
	ifaces := byName(v.c.Interfaces, func(i api.Interface) string { return i.Name })
	bridged := map[string]string{}
	for _, i := range v.c.Interfaces {
		if i.Type == api.InterfaceTypeBridge {
			for _, m := range List(i.Members) {
				bridged[m] = i.Name
			}
		}
	}
	clients := map[string]string{}
	for _, i := range v.c.Interfaces {
		p := func(f ...string) []string { return append(at("interfaces", i.Name), f...) }
		w := Wifi(i)
		if i.Type != api.InterfaceTypeWifi {
			if w != (api.WifiSettings{}) {
				v.add(p("wifi"), "Only Wi-Fi interfaces have these settings")
			}
			continue
		}
		if Str(i.Username) != "" {
			v.add(p("username"), "A Wi-Fi network has a password, but no user name")
		}
		if w.Role == nil {
			if w != (api.WifiSettings{}) || Str(i.Password) != "" || Str(i.Parent) != "" {
				v.add(p("wifi", "role"), "Choose what the card is: a client or an access point")
			}
			continue
		}
		if !w.Role.Valid() {
			v.add(p("wifi", "role"), "%q is not something that a Wi-Fi card can be", *w.Role)
			continue
		}
		if n := len(Str(w.Ssid)); n == 0 || n > 32 {
			v.add(p("wifi", "ssid"), "Enter the name of the Wi-Fi network, up to 32 characters. Some letters count as two or more")
		}
		band, channel, _ := WifiChannel(w)
		sec := WifiSecurity(i)
		if w.Security != nil && !sec.Valid() {
			v.add(p("wifi", "security"), "%q is not a way to protect a Wi-Fi network", sec)
		}
		switch pw := Str(i.Password); {
		case sec == api.WifiSettingsSecurityOpen || sec == api.WifiSettingsSecurityAccounts:
			if pw != "" {
				v.add(p("password"), "With this security, the network has no password of its own")
			}
		case len(pw) < 8 || len(pw) > 63 || !printable(pw):
			v.add(p("password"), "The password of a Wi-Fi network has 8 to 63 letters without accents, digits, signs and spaces")
		}
		if w.Country != nil && !w.Country.Valid() {
			v.add(p("wifi", "country"), "%q is not a country", *w.Country)
		}
		if WifiClient(i) {
			v.wifiClient(i, bridged[i.Name], ifaces, clients)
			continue
		}
		if Bool(w.FourAddress) {
			v.add(p("wifi", "fourAddress"), "Only a client needs this. An access point can be in a bridge without it")
		}
		if _, remote := WifiRemote(v.c, i); sec == api.WifiSettingsSecurityAccounts && !remote && !RadiusOn(v.c) {
			v.add(p("wifi", "security"), "Turn on the built-in RADIUS server on the page 802.1X accounts, or choose remote servers")
		}
		card := i
		if Str(i.Parent) != "" {
			// It uses the radio of the card, and that has one channel.
			if w.Band != nil || w.Channel != nil || w.Width != nil || w.Country != nil {
				v.add(p("wifi"), "The country, band, channel and width are those of the card %s", *i.Parent)
			}
			var ok bool
			if card, ok = ifaces[*i.Parent]; !ok {
				continue // said already
			}
			if !WifiAccessPoint(card) || Str(card.Parent) != "" {
				v.add(p("parent"), "Choose a Wi-Fi card that is an access point itself. For both on one card, the card is the access point, and the client is the interface on it")
				continue
			}
			band, _, _ = WifiChannel(Wifi(card))
		} else {
			if w.Country == nil {
				v.add(p("wifi", "country"), "Choose the country, which decides about the channels")
			}
			if w.Band != nil && !band.Valid() {
				v.add(p("wifi", "band"), "%q is not a band", band)
			} else if !channelOf(band, channel) {
				v.add(p("wifi", "channel"), "The %s GHz band has no channel %d. Try %s", band, channel, map[api.WifiSettingsBand]string{api.WifiSettingsBandN24: "1, 6 or 11", api.WifiSettingsBandN5: "36, 40, 44 or 48", api.WifiSettingsBandN6: "5, 21, 37 or 53"}[band])
			}
			if w.Width != nil && !w.Width.Valid() {
				v.add(p("wifi", "width"), "A channel is 20, 40, 80 or 160 MHz wide")
			} else if w.Width != nil && band == api.WifiSettingsBandN24 && *w.Width > 40 {
				v.add(p("wifi", "width"), "On 2.4 GHz, a channel is 20 or 40 MHz wide")
			}
		}
		if band == api.WifiSettingsBandN6 && (sec == api.WifiSettingsSecurityWpa2 || sec == api.WifiSettingsSecurityWpa2Wpa3) {
			v.add(p("wifi", "security"), "The 6 GHz band allows no WPA2. Choose wpa3")
		}
	}
}

func (v *checker) wifiClient(i api.Interface, bridge string, ifaces map[string]api.Interface, clients map[string]string) {
	p := func(f ...string) []string { return append(at("interfaces", i.Name), f...) }
	w := Wifi(i)
	if Str(i.Parent) != "" {
		// The card is an access point, and this works next to it.
		if card, ok := ifaces[*i.Parent]; ok && (!WifiAccessPoint(card) || Str(card.Parent) != "") {
			v.add(p("parent"), "Choose a Wi-Fi card that is an access point itself. A card that is only a client needs no second interface")
		} else if o := clients[*i.Parent]; o != "" {
			v.add(p("parent"), "%s is a client on this card already, and a card can be only one", o)
		}
		clients[*i.Parent] = i.Name
		if w.Country != nil {
			v.add(p("wifi", "country"), "The country is that of the card %s", *i.Parent)
		}
	}
	if w.Band != nil || w.Channel != nil || w.Width != nil {
		v.add(p("wifi"), "The other access point decides the band, channel and width")
	}
	if Bool(w.Isolate) {
		v.add(p("wifi", "isolate"), "Only an access point can keep its devices apart")
	}
	if WifiSecurity(i) == api.WifiSettingsSecurityAccounts {
		v.add(p("wifi", "security"), "As a client, the firewall cannot join a network with accounts yet")
	}
	if bridge != "" && !Bool(w.FourAddress) {
		v.add(p("wifi", "fourAddress"), "An access point sends only what is for its client, so devices behind %s get no answers. Turn this on when the access point has 4-address mode (WDS) too. Otherwise take %s out of the bridge and give it an address and a zone of its own", bridge, i.Name)
	}
}

func printable(s string) bool {
	for _, r := range s {
		if r < ' ' || r > '~' {
			return false
		}
	}
	return true
}

func channelOf(band api.WifiSettingsBand, n int) bool {
	switch band {
	case api.WifiSettingsBandN24:
		return n >= 1 && n <= 14
	case api.WifiSettingsBandN5:
		return n >= 36 && n <= 144 && n%4 == 0 && (n <= 64 || n >= 100) || n >= 149 && n <= 177 && n%4 == 1
	}
	return n >= 1 && n <= 233 && n%4 == 1
}
