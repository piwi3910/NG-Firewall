package render

import (
	"encoding/json"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/wifi"
)

// ownWifiSecret is between our access point and our RADIUS server. The server
// takes it only from this machine itself, where nobody else can listen.
const ownWifiSecret = "kvguard-own-access-point"

func init() { features = append(features, wifiCards) }

// WifiFile is the plan for a card. What the card can do is known only when its
// service starts, and that writes the settings for hostapd or wpa_supplicant.
func WifiFile(card string) string { return GeneratedDir + "/wifi-" + card + ".json" }

func wifiCards(r *Rendered, c model.Config, _ objects.Contents) {
	bridge := map[string]string{}
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeBridge {
			for _, m := range model.List(i.Members) {
				bridge[m] = i.Name
			}
		}
	}
	network := func(i api.Interface) wifi.Network {
		w := model.Wifi(i)
		n := wifi.Network{Interface: i.Name, SSID: model.Str(w.Ssid), Security: string(model.WifiSecurity(i)), Password: model.Str(i.Password),
			Bridge: bridge[i.Name], Hidden: model.Bool(w.Hidden), Isolate: model.Bool(w.Isolate)}
		if n.Security == wifi.Accounts {
			servers, remote := model.WifiRemote(c, i)
			if !remote {
				n.Secret = ownWifiSecret
				return n
			}
			n.Identifier = c.System.Hostname
			for _, s := range servers {
				auth, acct := model.RadiusPorts(s)
				if !model.Bool(s.Accounting) {
					acct = 0
				}
				n.Servers = append(n.Servers, wifi.Server{Address: s.Address, Port: auth, Secret: model.Str(s.Secret), Accounting: acct})
			}
		}
		return n
	}
	for _, i := range c.Interfaces {
		w := model.Wifi(i)
		if i.Type != api.InterfaceTypeWifi || w.Role == nil || model.WifiCard(i) != i.Name && !model.WifiClient(i) {
			continue
		}
		p := wifi.Plan{Interface: i.Name, AccessPoint: model.WifiAccessPoint(i), FourAddress: model.Bool(w.FourAddress), Networks: []wifi.Network{network(i)}}
		if w.Country != nil {
			p.Country = string(*w.Country)
		}
		if p.Card = model.Str(i.Parent); p.Card != "" {
			if o, ok := model.FindInterface(c, p.Card); ok && model.Wifi(o).Country != nil {
				p.Country = string(*model.Wifi(o).Country)
			}
		}
		service := "kvguard-wifi-client@"
		if p.AccessPoint {
			service = "kvguard-wifi-ap@"
			band, channel, width := model.WifiChannel(w)
			p.Band, p.Channel, p.Width = string(band), channel, width
			for _, o := range c.Interfaces {
				if o.Name == i.Name || model.WifiCard(o) != i.Name || model.InterfaceOff(c, o.Name) {
					continue
				}
				if model.WifiAccessPoint(o) {
					p.Networks = append(p.Networks, network(o))
				} else if model.WifiClient(o) {
					p.Client, p.ClientSSID = o.Name, model.Str(model.Wifi(o).Ssid)
				}
			}
		}
		b, _ := json.MarshalIndent(p, "", "  ")
		file := WifiFile(i.Name)
		r.Files[file] = File{Content: string(b) + "\n", Mode: 0o600}
		// Without the card, or on a channel that it cannot use, everything else works.
		r.Units = append(r.Units, Unit{Name: service + i.Name + ".service", Files: []string{file}, Interface: i.Name, Optional: true})
		if p.Client != "" {
			r.Units = append(r.Units, Unit{Name: "kvguard-wifi-follow@" + i.Name + ".service", Files: []string{file}, Interface: i.Name, Optional: true})
		}
	}
}
