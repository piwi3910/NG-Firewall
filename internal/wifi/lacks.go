package wifi

import (
	"fmt"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Lacks lists what c asks of the Wi-Fi cards of this machine that they cannot do. With
// missing, that includes cards that are not there.
func Lacks(c model.Config, missing bool) []api.Problem {
	if !slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return i.Type == api.InterfaceTypeWifi }) {
		return nil
	}
	var all []Card
	if k, err := dial(); err == nil {
		defer k.close()
		if all, err = k.cards(); err != nil {
			return nil // nothing is known, so nothing is refused
		}
		return lacks(c, all, missing, k.fourAddress)
	}
	return lacks(c, nil, missing, nil)
}

func lacks(c model.Config, all []Card, missing bool, four func(Card) bool) []api.Problem {
	var out []api.Problem
	say := func(name string, err any, path ...string) {
		out = append(out, api.Problem{Path: append([]string{"interfaces", name}, path...), Message: sentence(fmt.Sprint(err))})
	}
	find := func(name string) (Card, bool) {
		for _, x := range all {
			if x.find(name) != nil {
				return x, true
			}
		}
		return Card{}, false
	}
	for _, i := range c.Interfaces {
		if i.Type != api.InterfaceTypeWifi {
			continue
		}
		x, ok := find(model.WifiCard(i))
		if !ok {
			if missing && model.Str(i.Parent) == "" {
				say(i.Name, "this firewall has no Wi-Fi card with this name", "name")
			}
			continue
		}
		w := model.Wifi(i)
		if model.WifiClient(i) {
			if !x.Client {
				say(i.Name, "this card cannot be a client", "wifi", "role")
			}
			if model.Bool(w.FourAddress) && !four(x) {
				say(i.Name, "a client on this card cannot be in a bridge. Take it out, and give it an address and a zone of its own", "wifi", "fourAddress")
			}
		}
		if !model.WifiAccessPoint(i) || model.Str(i.Parent) != "" {
			continue
		}
		// What the access points and the client on this card need together.
		extra, client := []string{}, ""
		for _, o := range c.Interfaces {
			if o.Name == i.Name || model.WifiCard(o) != i.Name {
				continue
			}
			if model.WifiAccessPoint(o) {
				extra = append(extra, o.Name)
			} else if model.WifiClient(o) {
				client = o.Name
			}
		}
		most := x.Networks
		if client != "" {
			if x.together(1).channels == 0 {
				say(client, errNotBoth, "parent")
			} else {
				most = x.most()
			}
		}
		for n, name := range extra {
			if n+2 > most {
				say(name, fmt.Sprintf("this card can send only %s at a time", networks(most)), "parent")
			}
		}
		x.channel(i, w, say)
	}
	return out
}

// channel checks the place of an access point.
func (x Card) channel(i api.Interface, w api.WifiSettings, say func(string, any, ...string)) {
	if !x.AP {
		say(i.Name, "this card can only be a client, not an access point", "wifi", "role")
		return
	}
	band, channel, _ := model.WifiChannel(w)
	var b *Band
	for n := range x.Bands {
		if x.Bands[n].Name == string(band) {
			b = &x.Bands[n]
		}
	}
	switch {
	case b == nil:
		say(i.Name, fmt.Sprintf("this card has no %s GHz band", band), "wifi", "band")
		return
	case b.Name == Band6 && !b.HE:
		say(i.Name, "this card cannot be an access point on 6 GHz", "wifi", "band")
		return
	}
	if w.Width != nil && int(*w.Width) > b.Width() {
		say(i.Name, fmt.Sprintf("on %s GHz, a channel of this card is up to %d MHz wide", band, b.Width()), "wifi", "width")
	}
	c := b.channel(channel)
	if c == nil {
		say(i.Name, fmt.Sprintf("this card has no channel %d on %s GHz", channel, band), "wifi", "channel")
		return
	}
	// The rules in force say nothing about another country, but radar is the same nearly everywhere.
	if !(c.Radar && !x.Radar) && !x.Own && (w.Country == nil || string(*w.Country) != x.Country) {
		return
	}
	if why := x.Refuses(*c); why != "" {
		if free := x.free(*b); free != "" {
			say(i.Name, fmt.Sprintf("channel %d on %s GHz: %s. It can use %s", channel, band, why, free), "wifi", "channel")
		} else {
			say(i.Name, fmt.Sprintf("this card cannot be an access point on %s GHz here", band), "wifi", "band")
		}
	}
}
