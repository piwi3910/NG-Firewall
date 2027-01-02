package wifi

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Plan is what a card has to do. The configuration decides it, and the card how
// far that goes.
type Plan struct {
	Interface   string    `json:"interface"`
	AccessPoint bool      `json:"accessPoint,omitempty"`
	Country     string    `json:"country,omitempty"`
	Band        string    `json:"band,omitempty"`
	Channel     int       `json:"channel,omitempty"`
	Width       int       `json:"width,omitempty"`
	FourAddress bool      `json:"fourAddress,omitempty"`
	Networks    []Network `json:"networks"` // one for a client
	// Card is the interface of the card, for a client next to an access point.
	Card string `json:"card,omitempty"`
	// Client is that client, for the access point.
	Client     string `json:"client,omitempty"`
	ClientSSID string `json:"clientSsid,omitempty"`
}

// Network is a Wi-Fi network to join or to make.
type Network struct {
	Interface string `json:"interface"`
	SSID      string `json:"ssid"`
	Security  string `json:"security"`
	Password  string `json:"password,omitempty"`
	Bridge    string `json:"bridge,omitempty"`
	Hidden    bool   `json:"hidden,omitempty"`
	Isolate   bool   `json:"isolate,omitempty"`
	Secret    string `json:"secret,omitempty"` // of the built-in RADIUS server
	// Servers are RADIUS servers elsewhere, which take the place of the built-in one.
	Servers []Server `json:"servers,omitempty"`
	// Identifier tells them which firewall asks.
	Identifier string `json:"identifier,omitempty"`
}

// Server is a RADIUS server elsewhere.
type Server struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Secret  string `json:"secret"`
	// Accounting is the port for reports, or 0 without them.
	Accounting int `json:"accounting,omitempty"`
}

// The ways to protect a network, as the configuration names them.
const (
	Mixed    = "wpa2-wpa3"
	WPA3     = "wpa3"
	WPA2     = "wpa2"
	Accounts = "accounts"
	Open     = "open"
)

// spot is the place of an access point in a band.
type spot struct {
	band           Band
	channel, width int
	center         int // of the whole width
	plus           bool
}

// place finds the channel for an access point, and makes it less wide than
// wanted where the card or the country needs that.
func (x Card) place(p Plan) (spot, error) {
	if !x.AP {
		return spot{}, errors.New("this card can only be a client, not an access point")
	}
	if len(p.Networks) > max(x.Networks, 1) {
		return spot{}, fmt.Errorf("this card can send only %s at a time, and there are %d", networks(x.Networks), len(p.Networks))
	}
	if p.Client != "" && x.together(len(p.Networks)).channels == 0 {
		if x.together(1).channels > 0 {
			return spot{}, fmt.Errorf("next to a client, this card can send only %s", networks(x.most()))
		}
		return spot{}, errNotBoth
	}
	i := slices.IndexFunc(x.Bands, func(b Band) bool { return b.Name == p.Band })
	if i < 0 {
		return spot{}, fmt.Errorf("this card has no %s GHz band", p.Band)
	}
	b := x.Bands[i]
	c := b.channel(p.Channel)
	if c == nil {
		return spot{}, fmt.Errorf("this card has no channel %d on %s GHz", p.Channel, p.Band)
	}
	if why := x.Refuses(*c); why != "" {
		s := fmt.Sprintf("channel %d on %s GHz: %s", p.Channel, p.Band, why)
		if free := x.free(b); len(free) > 0 {
			s += ". It can use " + free
		} else {
			s += ". It cannot be an access point on this band at all here"
		}
		return spot{}, errors.New(s)
	}
	if p.Band == Band6 && !b.HE {
		return spot{}, errors.New("this card cannot be an access point on 6 GHz")
	}
	for w := min(p.Width, b.Width()); w > 20; w /= 2 {
		first, n := group(p.Band, p.Channel, w)
		if first > 0 && x.fits(b, first, n, w) {
			return spot{b, p.Channel, w, first + (n-1)*2, p.Channel == first || (p.Channel-first)/4%2 == 0}, nil
		}
	}
	return spot{b, p.Channel, 20, p.Channel, false}, nil
}

var errNotBoth = errors.New("this card cannot be an access point and a client at the same time")

// most is how many networks the card can send next to a client.
func (x Card) most() int {
	n := 0
	for _, p := range x.pairs {
		n = max(n, p.networks)
	}
	return n
}

func networks(n int) string {
	if n <= 1 {
		return "one network"
	}
	return fmt.Sprintf("%d networks", n)
}

// free names the channels that an access point can use.
func (x Card) free(b Band) string {
	var out []string
	for _, c := range b.Channels {
		if x.Refuses(c) == "" {
			out = append(out, fmt.Sprint(c.Number))
		}
	}
	return strings.Join(out, ", ")
}

// group returns the first of the n channels of 20 MHz that a wide channel has.
func group(band string, channel, width int) (first, n int) {
	n = width / 20
	switch {
	case band == Band2:
		// Any two that are four apart.
		if channel <= 7 {
			return channel, 2
		}
		return channel - 4, 2
	case band == Band6:
		return (channel-1)/(4*n)*(4*n) + 1, n
	case channel >= 149:
		return (channel-149)/(4*n)*(4*n) + 149, n
	case channel >= 36:
		return (channel-36)/(4*n)*(4*n) + 36, n
	}
	return 0, n
}

// fits says whether an access point can use all parts of a wide channel.
func (x Card) fits(b Band, first, n, width int) bool {
	for i := range n {
		c := b.channel(first + 4*i)
		if c == nil || x.Refuses(*c) != "" || width >= 80 && c.No80 || width >= 160 && c.No160 {
			return false
		}
		if b.Name != Band6 && (i%2 == 0 && c.NoPlus || i%2 == 1 && c.NoMinus) {
			return false
		}
	}
	return true
}

const written = "# Written for this card. Changes made here are lost.\n"

// hostapd writes the settings for an access point.
func (x Card) hostapd(p Plan) (string, error) {
	s, err := x.place(p)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	b.WriteString(written)
	w("interface=%s\ndriver=nl80211\nlogger_syslog=0\nlogger_stdout=-1\nlogger_stdout_level=2", p.Interface)
	w("country_code=%s\nieee80211d=1\nwmm_enabled=1", p.Country)
	mode := "a"
	if p.Band == Band2 {
		mode = "g"
	}
	w("hw_mode=%s\nchannel=%d", mode, s.channel)
	if p.Band == Band5 {
		w("ieee80211h=1")
	}
	wide := map[int]int{80: 1, 160: 2}[s.width]
	if s.band.HT != 0 && p.Band != Band6 {
		w("ieee80211n=1\nht_capab=%s", s.ht())
	}
	if s.band.VHT != 0 && p.Band == Band5 {
		w("ieee80211ac=1\nvht_capab=%s\nvht_oper_chwidth=%d", s.vht(), wide)
		if wide > 0 {
			w("vht_oper_centr_freq_seg0_idx=%d", s.center)
		}
	}
	if s.band.HE {
		w("ieee80211ax=1")
		if p.Band != Band2 {
			w("he_oper_chwidth=%d", wide)
			if s.width > 20 {
				w("he_oper_centr_freq_seg0_idx=%d", s.center)
			}
		}
		if p.Band == Band6 {
			w("op_class=%d", map[int]int{20: 131, 40: 132, 80: 133, 160: 134}[s.width])
		}
	}
	for i, n := range p.Networks {
		if i > 0 {
			w("\nbss=%s", n.Interface)
		}
		n.hostapd(w, p.Band)
	}
	return b.String(), nil
}

// ht lists the abilities for 802.11n that hostapd has to be told.
func (s spot) ht() string {
	out := ""
	if s.width >= 40 {
		if s.plus {
			out += "[HT40+]"
		} else {
			out += "[HT40-]"
		}
		if s.band.HT&(1<<6) != 0 {
			out += "[SHORT-GI-40]"
		}
	}
	if s.band.HT&(1<<5) != 0 {
		out += "[SHORT-GI-20]"
	}
	return out
}

// vht lists the abilities for 802.11ac.
func (s spot) vht() string {
	out := ""
	switch s.band.VHT & 3 {
	case 1:
		out += "[MAX-MPDU-7991]"
	case 2:
		out += "[MAX-MPDU-11454]"
	}
	if s.width == 160 {
		out += "[VHT160]"
	}
	if s.band.VHT&(1<<5) != 0 {
		out += "[SHORT-GI-80]"
	}
	if s.width == 160 && s.band.VHT&(1<<6) != 0 {
		out += "[SHORT-GI-160]"
	}
	if n := s.band.VHT >> 23 & 7; n > 0 {
		out += fmt.Sprintf("[MAX-A-MPDU-LEN-EXP%d]", n)
	}
	return out
}

func (n Network) hostapd(w func(string, ...any), band string) {
	// As numbers, so that no character of the name means something else.
	w("ssid2=%s\nutf8_ssid=1\nctrl_interface=%s/ap", hex.EncodeToString([]byte(n.SSID)), Dir)
	if n.Hidden {
		w("ignore_broadcast_ssid=1")
	}
	if n.Isolate {
		w("ap_isolate=1")
	}
	if n.Bridge != "" {
		w("bridge=%s", n.Bridge)
	}
	keys, protect := "", 1
	switch n.Security {
	case Open:
		if band != Band6 {
			return
		}
		keys, protect = "OWE", 2
	case Accounts:
		keys = "WPA-EAP WPA-EAP-SHA256"
		if band == Band6 {
			keys, protect = "WPA-EAP-SHA256", 2
		}
		if len(n.Servers) > 0 {
			// hostapd moves on after about 45 seconds of silence. It has no way to look whether the
			// first server is back (radius_retry_primary_interval just moves to it), so it stays with one that answers.
			w("ieee8021x=1\nnas_identifier=%s", n.Identifier)
			for _, s := range n.Servers {
				w("auth_server_addr=%s\nauth_server_port=%d\nauth_server_shared_secret=%s", s.Address, s.Port, s.Secret)
				if s.Accounting != 0 {
					w("acct_server_addr=%s\nacct_server_port=%d\nacct_server_shared_secret=%s", s.Address, s.Accounting, s.Secret)
				}
			}
			break
		}
		w("ieee8021x=1\nnas_identifier=%s\nown_ip_addr=127.0.0.1", n.Interface)
		w("auth_server_addr=127.0.0.1\nauth_server_port=1812\nauth_server_shared_secret=%s", n.Secret)
		w("acct_server_addr=127.0.0.1\nacct_server_port=1813\nacct_server_shared_secret=%s", n.Secret)
	case WPA2:
		keys = "WPA-PSK WPA-PSK-SHA256"
	case WPA3:
		keys, protect = "SAE", 2
	default:
		keys = "WPA-PSK WPA-PSK-SHA256 SAE"
		w("sae_require_mfp=1")
	}
	w("wpa=2\nwpa_key_mgmt=%s\nrsn_pairwise=CCMP\nieee80211w=%d", keys, protect)
	if strings.Contains(keys, "SAE") {
		// Both ways to derive the key. 6 GHz allows only the newer one.
		pwe := 2
		if band == Band6 {
			pwe = 1
		}
		w("sae_pwe=%d", pwe)
	}
	if strings.Contains(keys, "PSK") || strings.Contains(keys, "SAE") {
		w("wpa_passphrase=%s", n.Password)
	}
}

// supplicant writes the settings for a client.
func supplicant(p Plan) string {
	n := p.Networks[0]
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	b.WriteString(written)
	w("ctrl_interface=%s/client\nsae_pwe=2", Dir)
	if p.Country != "" {
		w("country=%s", p.Country)
	}
	network := func(keys string, protect, priority int) {
		w("network={\n\tssid=%s\n\tkey_mgmt=%s\n\tieee80211w=%d\n\tpriority=%d", hex.EncodeToString([]byte(n.SSID)), keys, protect, priority)
		if n.Hidden {
			w("\tscan_ssid=1")
		}
		if n.Security != Open {
			w("\tproto=RSN\n\tpsk=\"%s\"", n.Password)
		}
		w("}")
	}
	switch n.Security {
	case Open:
		// Encrypted without a password where the network can.
		network("OWE", 2, 1)
		network("NONE", 0, 0)
	case WPA2:
		network("WPA-PSK WPA-PSK-SHA256", 1, 0)
	case WPA3:
		network("SAE", 2, 0)
	default:
		network("WPA-PSK WPA-PSK-SHA256 SAE", 1, 0)
	}
	return b.String()
}
