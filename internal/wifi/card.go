// Package wifi drives Wi-Fi cards as a client or an access point. hostapd and
// wpa_supplicant do the work. This finds out what a card can do, writes settings
// for them that fit it, and tells what happens.
package wifi

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Dir has the settings, sockets and reports of the services.
const Dir = "/run/kvguard-wifi"

// The bands, as the configuration names them.
const (
	Band2 = "2.4"
	Band5 = "5"
	Band6 = "6"
)

// Channel is a channel of 20 MHz as the card and the country allow it.
type Channel struct {
	Number, MHz     int
	Off             bool // not here
	ListenOnly      bool // only a client may use it, after it heard an access point there
	Radar           bool // needs a card that listens for radar
	NoPlus, NoMinus bool // no 40 MHz with the channel above or below
	No80, No160     bool
}

// Band is what a card can do on a band.
type Band struct {
	Name     string
	Channels []Channel
	HT       uint16 // capabilities for 802.11n, 0 for none
	VHT      uint32 // for 802.11ac
	HE       bool   // 802.11ax as an access point
	heWidths byte
}

// Card is a Wi-Fi card.
type Card struct {
	index      uint32
	Interfaces []Interface
	Client, AP bool
	Networks   int // that an access point can send at the same time
	pairs      []pair
	Radar      bool
	Bands      []Band
	Own        bool // decides about the country itself
	Country    string
}

// pair is a way to be an access point and a client at the same time.
type pair struct {
	networks int
	channels int // that the two can use at the same time
}

// together finds how the card can be an access point with this many networks
// and a client at the same time. Without a way, its channels are 0.
func (x Card) together(networks int) pair {
	var best pair
	for _, p := range x.pairs {
		if p.networks >= networks && p.channels > best.channels {
			best = p
		}
	}
	return best
}

// Interface is a network interface of a card.
type Interface struct {
	Name  string
	Index uint32
	Kind  uint32 // NL80211_IFTYPE_...
	SSID  string
	MHz   int // 0 when it uses no channel
	Width int
}

// numberOf turns a frequency into the number of its channel.
func numberOf(mhz int) int {
	switch {
	case mhz == 2484:
		return 14
	case mhz < 2484:
		return (mhz - 2407) / 5
	case mhz == 5935:
		return 2
	case mhz >= 5950:
		return (mhz - 5950) / 5
	}
	return (mhz - 5000) / 5
}

func bandOf(mhz int) string {
	switch {
	case mhz < 3000:
		return Band2
	case mhz < 5930:
		return Band5
	}
	return Band6
}

// cards asks for all cards and their interfaces.
func (c *conn) cards() ([]Card, error) {
	parts, err := c.ask(unix.NL80211_CMD_GET_WIPHY, unix.NLM_F_DUMP, attr{unix.NL80211_ATTR_SPLIT_WIPHY_DUMP, nil})
	if err != nil {
		return nil, err
	}
	out := readCards(parts)
	ifs, err := c.ask(unix.NL80211_CMD_GET_INTERFACE, unix.NLM_F_DUMP)
	if err != nil {
		return nil, err
	}
	for _, a := range ifs {
		i := slices.IndexFunc(out, func(x Card) bool { return x.index == a.num(unix.NL80211_ATTR_WIPHY) })
		if i < 0 || a.text(unix.NL80211_ATTR_IFNAME) == "" {
			continue
		}
		out[i].Interfaces = append(out[i].Interfaces, Interface{
			Name: a.text(unix.NL80211_ATTR_IFNAME), Index: a.num(unix.NL80211_ATTR_IFINDEX), Kind: a.num(unix.NL80211_ATTR_IFTYPE),
			SSID: strings.ToValidUTF8(string(a[unix.NL80211_ATTR_SSID]), "?"), MHz: int(a.num(unix.NL80211_ATTR_WIPHY_FREQ)), Width: widthOf(a.num(unix.NL80211_ATTR_CHANNEL_WIDTH)),
		})
	}
	for i := range out {
		slices.SortFunc(out[i].Interfaces, func(a, b Interface) int { return cmp.Compare(a.Index, b.Index) })
		as := []attr{}
		if out[i].Own {
			as = append(as, u32(unix.NL80211_ATTR_WIPHY, out[i].index))
		}
		if r, err := c.ask(unix.NL80211_CMD_GET_REG, 0, as...); err == nil && len(r) > 0 {
			out[i].Country = r[0].text(unix.NL80211_ATTR_REG_ALPHA2)
		}
	}
	return out, nil
}

func widthOf(v uint32) int {
	switch v {
	case unix.NL80211_CHAN_WIDTH_40:
		return 40
	case unix.NL80211_CHAN_WIDTH_80:
		return 80
	case unix.NL80211_CHAN_WIDTH_160, unix.NL80211_CHAN_WIDTH_80P80:
		return 160
	case unix.NL80211_CHAN_WIDTH_320:
		return 320
	}
	return 20
}

// readCards puts the parts together in which the kernel describes the cards.
func readCards(parts []attrs) []Card {
	var out []Card
	for _, a := range parts {
		n := a.num(unix.NL80211_ATTR_WIPHY)
		i := slices.IndexFunc(out, func(x Card) bool { return x.index == n })
		if i < 0 {
			i = len(out)
			out = append(out, Card{index: n})
		}
		x := &out[i]
		if a.has(unix.NL80211_ATTR_WIPHY_SELF_MANAGED_REG) {
			x.Own = true
		}
		for _, t := range items(a[unix.NL80211_ATTR_SUPPORTED_IFTYPES]) {
			switch t.kind {
			case unix.NL80211_IFTYPE_STATION:
				x.Client = true
			case unix.NL80211_IFTYPE_AP:
				x.AP = true
				x.Networks = max(x.Networks, 1)
			}
		}
		for _, combination := range items(a[unix.NL80211_ATTR_INTERFACE_COMBINATIONS]) {
			x.combination(parse(combination.data))
		}
		for _, b := range items(a[unix.NL80211_ATTR_WIPHY_BANDS]) {
			x.band(b.kind, parse(b.data))
		}
	}
	for i := range out {
		slices.SortFunc(out[i].Bands, func(a, b Band) int { return strings.Compare(a.Name, b.Name) })
	}
	return out
}

// combination reads which kinds of interfaces can work together.
func (x *Card) combination(a attrs) {
	total := int(a.num(unix.NL80211_IFACE_COMB_MAXNUM))
	networks, client := 0, false
	for _, l := range items(a[unix.NL80211_IFACE_COMB_LIMITS]) {
		limit := parse(l.data)
		kinds := parse(limit[unix.NL80211_IFACE_LIMIT_TYPES])
		most := int(limit.num(unix.NL80211_IFACE_LIMIT_MAX))
		ap, station := kinds.has(unix.NL80211_IFTYPE_AP), kinds.has(unix.NL80211_IFTYPE_STATION)
		if ap && station && !client {
			most-- // one of them is the client
		}
		client = client || station
		if ap {
			networks += most
			x.Networks = max(x.Networks, int(min(limit.num(unix.NL80211_IFACE_LIMIT_MAX), a.num(unix.NL80211_IFACE_COMB_MAXNUM))))
			x.Radar = x.Radar || a.num(unix.NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS) != 0
		}
	}
	if networks = min(networks, total-1); client && networks > 0 {
		x.pairs = append(x.pairs, pair{networks, max(1, int(a.num(unix.NL80211_IFACE_COMB_NUM_CHANNELS)))})
	}
}

// bands are the names by the number that the kernel gives them.
var bands = map[uint16]string{unix.NL80211_BAND_2GHZ: Band2, unix.NL80211_BAND_5GHZ: Band5, unix.NL80211_BAND_6GHZ: Band6}

// band adds a part of the description of a band. The first part has what the
// card can do there, and all of them have channels.
func (x *Card) band(kind uint16, a attrs) {
	name, ok := bands[kind]
	if !ok {
		return
	}
	i := slices.IndexFunc(x.Bands, func(b Band) bool { return b.Name == name })
	if i < 0 {
		i = len(x.Bands)
		x.Bands = append(x.Bands, Band{Name: name})
	}
	b := &x.Bands[i]
	for _, f := range items(a[unix.NL80211_BAND_ATTR_FREQS]) {
		p := parse(f.data)
		mhz := int(p.num(unix.NL80211_FREQUENCY_ATTR_FREQ))
		b.Channels = append(b.Channels, Channel{
			Number: numberOf(mhz), MHz: mhz, Off: p.has(unix.NL80211_FREQUENCY_ATTR_DISABLED), ListenOnly: p.has(unix.NL80211_FREQUENCY_ATTR_NO_IR),
			Radar: p.has(unix.NL80211_FREQUENCY_ATTR_RADAR), NoPlus: p.has(unix.NL80211_FREQUENCY_ATTR_NO_HT40_PLUS), NoMinus: p.has(unix.NL80211_FREQUENCY_ATTR_NO_HT40_MINUS),
			No80: p.has(unix.NL80211_FREQUENCY_ATTR_NO_80MHZ), No160: p.has(unix.NL80211_FREQUENCY_ATTR_NO_160MHZ),
		})
	}
	if a.has(unix.NL80211_BAND_ATTR_HT_CAPA) {
		b.HT = uint16(a.num(unix.NL80211_BAND_ATTR_HT_CAPA))
	}
	if a.has(unix.NL80211_BAND_ATTR_VHT_CAPA) {
		b.VHT = a.num(unix.NL80211_BAND_ATTR_VHT_CAPA)
	}
	for _, d := range items(a[unix.NL80211_BAND_ATTR_IFTYPE_DATA]) {
		p := parse(d.data)
		if phy := p[unix.NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY]; len(phy) > 0 && parse(p[unix.NL80211_BAND_IFTYPE_ATTR_IFTYPES]).has(unix.NL80211_IFTYPE_AP) {
			b.HE, b.heWidths = true, phy[0]
		}
	}
}

// Width is the widest channel of the band in MHz.
func (b Band) Width() int {
	switch {
	case b.Name == Band2:
		if b.HT&2 != 0 || b.heWidths&2 != 0 {
			return 40
		}
		return 20
	case b.HE && b.heWidths&8 != 0, b.VHT>>2&3 != 0:
		return 160
	case b.HE && b.heWidths&4 != 0, b.VHT != 0:
		return 80
	case b.HT&2 != 0:
		return 40
	}
	return 20
}

func (b Band) channel(number int) *Channel {
	i := slices.IndexFunc(b.Channels, func(c Channel) bool { return c.Number == number })
	if i < 0 {
		return nil
	}
	return &b.Channels[i]
}

// Refuses says why an access point cannot use a channel, or nothing.
func (x Card) Refuses(c Channel) string {
	switch {
	case !x.AP:
		return "the card can only be a client"
	case (c.Off || c.ListenOnly) && !x.Own && x.Country == "00":
		return "not allowed without the rules of a country"
	case c.Off:
		return "not allowed in this country"
	case c.ListenOnly && x.Own:
		return "the maker of the card allows only clients there"
	case c.ListenOnly:
		return "only for clients in this country"
	case c.Radar && !x.Radar:
		return "the card cannot listen for radar, which has priority there"
	}
	return ""
}

// main returns the interface that the card has by itself.
func (x Card) main() string {
	if len(x.Interfaces) == 0 {
		return ""
	}
	return x.Interfaces[0].Name
}

func (x Card) find(name string) *Interface {
	i := slices.IndexFunc(x.Interfaces, func(i Interface) bool { return i.Name == name })
	if i < 0 {
		return nil
	}
	return &x.Interfaces[i]
}

// IsCard says whether a network interface belongs to a Wi-Fi card.
func IsCard(name string) bool {
	_, err := os.Stat(filepath.Join("/sys/class/net", name, "phy80211"))
	return err == nil
}

// card finds the card with an interface.
func (c *conn) card(name string) (Card, error) {
	all, err := c.cards()
	if err != nil {
		return Card{}, err
	}
	for _, x := range all {
		if x.find(name) != nil {
			return x, nil
		}
	}
	if _, err := net.InterfaceByName(name); err != nil {
		return Card{}, fmt.Errorf("there is no interface %s", name)
	}
	return Card{}, fmt.Errorf("%s is no Wi-Fi card", name)
}

// setCountry asks for the radio rules of a country, and waits until they are in force.
func (c *conn) setCountry(country string) error {
	now := func() string {
		r, err := c.ask(unix.NL80211_CMD_GET_REG, 0)
		if err != nil || len(r) == 0 {
			return ""
		}
		return r[0].text(unix.NL80211_ATTR_REG_ALPHA2)
	}
	if country == "" || now() == country {
		return nil
	}
	// The list of countries can be newer than the driver, which looked for it once.
	_, _ = c.ask(unix.NL80211_CMD_RELOAD_REGDB, 0)
	if _, err := c.ask(unix.NL80211_CMD_REQ_SET_REG, 0, text(unix.NL80211_ATTR_REG_ALPHA2, country)); err != nil {
		return fmt.Errorf("the kernel does not take the country: %w", err)
	}
	for range 30 {
		if now() == country {
			// The driver narrows the channels down right after.
			time.Sleep(200 * time.Millisecond)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil // some cards decide themselves, and what they allow counts
}

// become makes an interface an access point or a client. A client can only be in
// a bridge with four addresses, and the bridge refuses it before.
func (c *conn) become(i Interface, kind uint32, four bool) error {
	flag := byte(0)
	if four {
		flag = 1
	}
	as := []attr{u32(unix.NL80211_ATTR_IFINDEX, i.Index), u32(unix.NL80211_ATTR_IFTYPE, kind)}
	if kind == unix.NL80211_IFTYPE_STATION {
		as = append(as, attr{unix.NL80211_ATTR_4ADDR, []byte{flag}})
	}
	if i.Kind == kind && kind == unix.NL80211_IFTYPE_AP {
		return nil
	}
	_, err := c.ask(unix.NL80211_CMD_SET_INTERFACE, 0, as...)
	if errors.Is(err, unix.EBUSY) {
		// Many cards change only while the interface is down.
		if err := errors.Join(up(i.Name, false)); err != nil {
			return err
		}
		_, err = c.ask(unix.NL80211_CMD_SET_INTERFACE, 0, as...)
		err = errors.Join(err, up(i.Name, true))
	}
	if errors.Is(err, unix.EOPNOTSUPP) && four {
		return errors.New("the card cannot be a client with four addresses. Take it out of the bridge")
	}
	return err
}

// up turns an interface on or off.
func up(name string, on bool) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	r, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, r); err != nil {
		return err
	}
	flags := r.Uint16() &^ unix.IFF_UP
	if on {
		flags |= unix.IFF_UP
	}
	r.SetUint16(flags)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, r)
}
