package wifi

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// control asks the program that drives an interface, and reads name=value.
func control(accessPoint bool, name, command string) map[string]string {
	out := map[string]string{}
	for l := range strings.Lines(controlText(accessPoint, name, command)) {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			out[k] = v
		}
	}
	return out
}

func controlText(accessPoint bool, name, command string) string {
	dir := "client"
	if accessPoint {
		dir = "ap"
	}
	own := filepath.Join(Dir, fmt.Sprintf("ask-%d-%d", os.Getpid(), time.Now().UnixNano()))
	c, err := net.DialUnix("unixgram", &net.UnixAddr{Name: own, Net: "unixgram"}, &net.UnixAddr{Name: filepath.Join(Dir, dir, name), Net: "unixgram"})
	if err != nil {
		_ = os.Remove(own)
		return ""
	}
	defer os.Remove(own)
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	b := make([]byte, 1<<14)
	if _, err := c.Write([]byte(command)); err != nil {
		return ""
	}
	n, err := c.Read(b)
	if err != nil {
		return ""
	}
	return string(b[:n])
}

// Status describes the Wi-Fi cards of this machine, and what they do for c.
func Status(c model.Config) []api.WifiCard {
	out := []api.WifiCard{}
	k, err := dial()
	if err == nil {
		defer k.close()
		var all []Card
		if all, err = k.cards(); err == nil {
			for _, x := range all {
				if x.main() != "" {
					out = append(out, k.describe(x, c))
				}
			}
		}
	}
	out = append(out, silent()...)
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeWifi && model.WifiCard(i) == i.Name && model.Wifi(i).Role != nil && !slices.ContainsFunc(out, func(x api.WifiCard) bool { return x.Name == i.Name }) {
			why := "The card is not there"
			if err != nil && !errors.Is(err, errNoWifi) {
				why = err.Error()
			}
			out = append(out, api.WifiCard{Name: i.Name, State: "missing", Problem: &why, Roles: []api.WifiCardRoles{}, Bands: []api.WifiBand{}})
		}
	}
	return out
}

func (k *conn) describe(x Card, c model.Config) api.WifiCard {
	out := api.WifiCard{Name: x.main(), State: "off", Roles: []api.WifiCardRoles{}, Bands: []api.WifiBand{}, MaxNetworks: &x.Networks, Country: &x.Country}
	for _, i := range x.Interfaces {
		if o, ok := model.FindInterface(c, i.Name); ok && o.Type == api.InterfaceTypeWifi && model.WifiCard(o) == i.Name {
			out.Name = i.Name
		}
	}
	out.Together = model.Ptr(map[int]api.WifiCardTogether{0: api.WifiCardTogetherNo, 1: api.WifiCardTogetherSameChannel}[min(x.together(1).channels, 2)])
	if x.together(1).channels > 1 {
		out.Together = model.Ptr(api.WifiCardTogetherAnyChannel)
	}
	out.FourAddress = model.Ptr(k.fourAddress(x))
	at := filepath.Join("/sys/class/net", out.Name, "device")
	if l, err := os.Readlink(at + "/driver"); err == nil {
		out.Driver = model.Ptr(filepath.Base(l))
	}
	if v, d := word(at+"/vendor"), word(at+"/device"); v != "" {
		out.Device = model.Ptr(strings.TrimPrefix(v, "0x") + ":" + strings.TrimPrefix(d, "0x"))
	}
	if x.Client {
		out.Roles = append(out.Roles, api.WifiCardRolesClient)
	}
	if x.AP {
		out.Roles = append(out.Roles, api.WifiCardRolesAccessPoint)
	}
	for _, b := range x.Bands {
		o := api.WifiBand{Band: api.WifiBandBand(b.Name), Width: b.Width(), AccessPoint: x.AP && (b.Name != Band6 || b.HE), Channels: []api.WifiChannel{}}
		for _, ch := range b.Channels {
			if ch.Off {
				continue
			}
			why := x.Refuses(ch)
			if why == "" && !o.AccessPoint {
				why = "the card can only be a client on this band"
			}
			w := api.WifiChannel{Number: ch.Number, AccessPoint: why == ""}
			if why != "" {
				w.Reason = &why
			}
			if ch.Radar && !x.Radar {
				w.Radar = model.Ptr(true)
			}
			o.Channels = append(o.Channels, w)
		}
		out.Bands = append(out.Bands, o)
	}
	set, ok := model.FindInterface(c, out.Name)
	w := model.Wifi(set)
	if !ok || set.Type != api.InterfaceTypeWifi || w.Role == nil {
		return out
	}
	if o, ok := clientOn(c, out.Name); ok {
		out.Client = k.second(x, o)
	}
	if b, err := os.ReadFile(problemFile(out.Name)); err == nil {
		out.State, out.Problem = "does not work", model.Ptr(sentence(string(b)))
		return out
	}
	i := x.find(out.Name)
	if i.MHz > 0 {
		out.Channel, out.Width, out.Band = model.Ptr(numberOf(i.MHz)), &i.Width, model.Ptr(bandOf(i.MHz))
	}
	if *w.Role == api.WifiSettingsRoleClient {
		k.client(&out, *i, w)
	} else {
		k.accessPoint(&out, x, c)
	}
	return out
}

// clientOn finds the client that works on a card next to an access point.
func clientOn(c model.Config, card string) (api.Interface, bool) {
	i := slices.IndexFunc(c.Interfaces, func(i api.Interface) bool { return model.WifiClient(i) && model.Str(i.Parent) == card })
	if i < 0 {
		return api.Interface{}, false
	}
	return c.Interfaces[i], true
}

// second describes the client next to an access point.
func (k *conn) second(x Card, o api.Interface) *api.WifiClient {
	var s api.WifiCard
	i := x.find(o.Name)
	if b, err := os.ReadFile(problemFile(o.Name)); err == nil {
		s.State, s.Problem = "does not work", model.Ptr(sentence(string(b)))
	} else if i == nil {
		s.State = "starting"
	} else if k.client(&s, *i, model.Wifi(o)); s.Active && i.MHz > 0 {
		s.Channel, s.Width, s.Band = model.Ptr(numberOf(i.MHz)), &i.Width, model.Ptr(bandOf(i.MHz))
	}
	return &api.WifiClient{Interface: o.Name, Active: s.Active, State: s.State, Problem: s.Problem, Ssid: s.Ssid, AccessPoint: s.AccessPoint,
		SignalDbm: s.SignalDbm, ReceiveMbps: s.ReceiveMbps, SendMbps: s.SendMbps, Channel: s.Channel, Width: s.Width, Band: s.Band}
}

func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (k *conn) client(out *api.WifiCard, i Interface, w api.WifiSettings) {
	s := control(false, i.Name, "STATUS")
	switch state := s["wpa_state"]; {
	case state == "COMPLETED":
		out.Active, out.State, out.Ssid = true, "connected", w.Ssid // the kernel does not say it when wpa_supplicant connects
	case state == "":
		out.State = "starting"
		return
	case strings.Contains(controlText(false, i.Name, "LIST_NETWORKS"), "TEMP-DISABLED"):
		out.State, out.Problem = "refused", model.Ptr("The network refuses this firewall. Check the password")
		return
	case state == "SCANNING" || state == "DISCONNECTED" || state == "INACTIVE":
		out.State = "looking for the network"
		if found, err := k.found(i.Index); err == nil && len(found) > 0 && !slices.ContainsFunc(found, func(f api.WifiFound) bool { return f.Ssid == model.Str(w.Ssid) }) {
			out.Problem = model.Ptr(fmt.Sprintf("No network with the name %s is in reach", model.Str(w.Ssid)))
		}
		return
	default:
		out.State = "connecting"
		return
	}
	for _, d := range k.stations(i.Index) {
		out.AccessPoint, out.SignalDbm, out.ReceiveMbps, out.SendMbps = &d.Mac, d.SignalDbm, d.ReceiveMbps, d.SendMbps
	}
}

func (k *conn) accessPoint(out *api.WifiCard, x Card, c model.Config) {
	switch control(true, out.Name, "STATUS")["state"] {
	case "ENABLED":
		out.Active, out.State = true, "sending"
	case "DFS":
		out.State = "listening for radar before it may send, which takes a minute or more"
	default:
		out.State = "starting"
	}
	all := []api.WifiNetwork{}
	for _, i := range x.Interfaces {
		o, ok := model.FindInterface(c, i.Name)
		if !ok || o.Type != api.InterfaceTypeWifi || i.Kind != unix.NL80211_IFTYPE_AP {
			continue
		}
		all = append(all, api.WifiNetwork{Interface: i.Name, Ssid: model.Str(model.Wifi(o).Ssid), Devices: k.stations(i.Index)})
	}
	out.Networks = &all
}

// stations lists who is at the other end of an interface.
func (k *conn) stations(index uint32) []api.WifiDevice {
	out := []api.WifiDevice{}
	all, err := k.ask(unix.NL80211_CMD_GET_STATION, unix.NLM_F_DUMP, u32(unix.NL80211_ATTR_IFINDEX, index))
	if err != nil {
		return out
	}
	for _, a := range all {
		d := api.WifiDevice{Mac: net.HardwareAddr(a[unix.NL80211_ATTR_MAC]).String()}
		s := parse(a[unix.NL80211_ATTR_STA_INFO])
		if b := s[unix.NL80211_STA_INFO_SIGNAL]; len(b) > 0 {
			d.SignalDbm = model.Ptr(int(int8(b[0])))
		}
		if s.has(unix.NL80211_STA_INFO_CONNECTED_TIME) {
			d.ConnectedSeconds = model.Ptr(int(s.num(unix.NL80211_STA_INFO_CONNECTED_TIME)))
		}
		d.ReceiveMbps, d.SendMbps = rate(s[unix.NL80211_STA_INFO_RX_BITRATE]), rate(s[unix.NL80211_STA_INFO_TX_BITRATE])
		out = append(out, d)
	}
	slices.SortFunc(out, func(a, b api.WifiDevice) int { return strings.Compare(a.Mac, b.Mac) })
	return out
}

func rate(b []byte) *float32 {
	a := parse(b)
	n := a.num(unix.NL80211_RATE_INFO_BITRATE32)
	if n == 0 {
		n = a.num(unix.NL80211_RATE_INFO_BITRATE)
	}
	if n == 0 {
		return nil
	}
	return model.Ptr(float32(math.Round(float64(n)) / 10))
}

// silent finds cards on the PCI bus that no driver made an interface for.
func silent() []api.WifiCard {
	var out []api.WifiCard
	all, _ := filepath.Glob("/sys/bus/pci/devices/*/class")
	for _, f := range all {
		dir := filepath.Dir(f)
		if !strings.HasPrefix(word(f), "0x0280") {
			continue
		}
		if ifs, _ := filepath.Glob(dir + "/net/*"); len(ifs) > 0 {
			continue
		}
		x := api.WifiCard{Name: filepath.Base(dir), State: "does not work", Roles: []api.WifiCardRoles{}, Bands: []api.WifiBand{},
			Device:  model.Ptr(strings.TrimPrefix(word(dir+"/vendor"), "0x") + ":" + strings.TrimPrefix(word(dir+"/device"), "0x")),
			Problem: model.Ptr("Linux has no driver for this card")}
		if l, err := os.Readlink(dir + "/driver"); err == nil {
			x.Driver = model.Ptr(filepath.Base(l))
			x.Problem = model.Ptr("The driver cannot start this card. Its firmware is probably missing")
		}
		out = append(out, x)
	}
	return out
}

// Scan looks for networks with a card. It takes some seconds.
func Scan(ctx context.Context, name string) ([]api.WifiFound, error) {
	c, err := dial()
	if err != nil {
		return nil, err
	}
	defer c.close()
	x, err := c.card(name)
	if err != nil {
		return nil, err
	}
	i := x.find(name)
	if err := errors.Join(unblock(name), up(name, true)); err != nil {
		return nil, err
	}
	news, err := dial()
	if err != nil {
		return nil, err
	}
	defer news.close()
	if err := errors.Join(news.events("scan"), news.patience(time.Second)); err != nil {
		return nil, err
	}
	as := []attr{u32(unix.NL80211_ATTR_IFINDEX, i.Index), {unix.NL80211_ATTR_SCAN_SSIDS, pack([]attr{{1, nil}})}}
	if i.Kind == unix.NL80211_IFTYPE_AP {
		as = append(as, u32(unix.NL80211_ATTR_SCAN_FLAGS, unix.NL80211_SCAN_FLAG_AP))
	}
	switch _, err := c.ask(unix.NL80211_CMD_TRIGGER_SCAN, 0, as...); {
	case errors.Is(err, unix.EBUSY): // a client looks around by itself
	case errors.Is(err, unix.EOPNOTSUPP):
		return nil, errors.New("this card cannot look around while it is an access point")
	case err != nil:
		return nil, fmt.Errorf("the card does not look around: %w", err)
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end) && ctx.Err() == nil; {
		ms, _, _ := news.read(0) // nothing for a second is no error
		if slices.ContainsFunc(ms, func(m message) bool {
			return m.num(unix.NL80211_ATTR_IFINDEX) == i.Index && (m.command == unix.NL80211_CMD_NEW_SCAN_RESULTS || m.command == unix.NL80211_CMD_SCAN_ABORTED)
		}) {
			break
		}
	}
	return c.found(i.Index)
}

// found returns what the last look around found.
func (k *conn) found(index uint32) ([]api.WifiFound, error) {
	all, err := k.ask(unix.NL80211_CMD_GET_SCAN, unix.NLM_F_DUMP, u32(unix.NL80211_ATTR_IFINDEX, index))
	if err != nil {
		return nil, err
	}
	out := []api.WifiFound{}
	for _, a := range all {
		b := parse(a[unix.NL80211_ATTR_BSS])
		mhz := int(b.num(unix.NL80211_BSS_FREQUENCY))
		ies := b[unix.NL80211_BSS_INFORMATION_ELEMENTS]
		if len(ies) == 0 {
			ies = b[unix.NL80211_BSS_BEACON_IES]
		}
		f := api.WifiFound{AccessPoint: net.HardwareAddr(b[unix.NL80211_BSS_BSSID]).String(), Band: bandOf(mhz), Channel: numberOf(mhz)}
		f.Ssid, f.Security = elements(ies, b.num(unix.NL80211_BSS_CAPABILITY)&0x10 != 0)
		if b.has(unix.NL80211_BSS_SIGNAL_MBM) {
			f.SignalDbm = model.Ptr(int(int32(b.num(unix.NL80211_BSS_SIGNAL_MBM))) / 100)
		}
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b api.WifiFound) int {
		return cmp.Or(cmp.Compare(signal(b), signal(a)), strings.Compare(a.Ssid, b.Ssid))
	})
	return out, nil
}

func signal(f api.WifiFound) int {
	if f.SignalDbm == nil {
		return -200
	}
	return *f.SignalDbm
}

// elements reads the name and the protection from what an access point says.
func elements(b []byte, private bool) (ssid, security string) {
	security = Open
	if private {
		security = "wep"
	}
	for len(b) >= 2 && len(b) >= 2+int(b[1]) {
		kind, data := b[0], b[2:2+int(b[1])]
		b = b[2+len(data):]
		switch {
		case kind == 0 && strings.Trim(string(data), "\x00") != "":
			ssid = strings.ToValidUTF8(string(data), "?")
		case kind == 48:
			security = protection(data)
		case kind == 221 && len(data) > 3 && string(data[:4]) == "\x00\x50\xf2\x01" && security == "wep":
			security = "wpa"
		}
	}
	return ssid, security
}

// protection reads how devices join from the element for WPA2 and WPA3.
func protection(b []byte) string {
	skip := func(lists int) bool { // of four bytes each, after their number
		for range lists {
			if len(b) < 2 {
				return false
			}
			n := 2 + 4*int(binary.LittleEndian.Uint16(b))
			if len(b) < n {
				return false
			}
			b = b[n:]
		}
		return true
	}
	if len(b) < 6 {
		return WPA2
	}
	b = b[6:]
	if !skip(1) || len(b) < 2 {
		return WPA2
	}
	n := int(binary.LittleEndian.Uint16(b))
	b = b[2:]
	var psk, sae, accounts, owe bool
	for i := 0; i < n && len(b) >= 4; i, b = i+1, b[4:] {
		if string(b[:3]) != "\x00\x0f\xac" {
			continue
		}
		switch b[3] {
		case 1, 3, 5, 11, 12, 13:
			accounts = true
		case 2, 4, 6, 19, 20:
			psk = true
		case 8, 9, 24, 25:
			sae = true
		case 18:
			owe = true
		}
	}
	switch {
	case psk && sae:
		return Mixed
	case sae:
		return WPA3
	case accounts:
		return Accounts
	case owe:
		return Open
	}
	return WPA2
}
