package wifi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// madeFile says that an interface is ours and goes with its client.
func madeFile(name string) string { return filepath.Join(Dir, name+".made") }

// addClient adds the interface for a client next to an access point.
func (c *conn) addClient(x Card, name string) error {
	if x.find(name) != nil {
		return nil
	}
	// Two interfaces of a card need different addresses, and the same ones each
	// time, because DHCP servers know a client by it.
	card, err := net.InterfaceByName(x.main())
	if err != nil {
		return err
	}
	_, err = c.ask(unix.NL80211_CMD_NEW_INTERFACE, 0, u32(unix.NL80211_ATTR_WIPHY, x.index), text(unix.NL80211_ATTR_IFNAME, name),
		u32(unix.NL80211_ATTR_IFTYPE, unix.NL80211_IFTYPE_STATION), attr{unix.NL80211_ATTR_MAC, second(card.HardwareAddr)})
	if err != nil {
		if again, look := c.card(x.main()); look == nil && again.find(name) != nil {
			return nil // the service of the other one was faster
		}
		return err
	}
	return store.Write(madeFile(name), nil, 0o600)
}

// second makes another hardware address out of that of a card.
func second(mac net.HardwareAddr) net.HardwareAddr {
	out := slices.Clone(mac)
	if len(out) < 6 {
		return out
	}
	if out[0]&2 == 0 {
		out[0] |= 2 // chosen here, not by the maker
	} else {
		out[1] ^= 0x80
	}
	return out
}

// Leave removes the interface of a client that is no longer wanted.
func Leave(file string) error {
	if _, err := os.Stat(file); err == nil {
		return nil // it starts again
	}
	name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(file), "wifi-"), ".json")
	if _, err := os.Stat(madeFile(name)); err != nil {
		return nil
	}
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.close()
	i, err := net.InterfaceByName(name)
	if err == nil {
		_, err = c.ask(unix.NL80211_CMD_DEL_INTERFACE, 0, u32(unix.NL80211_ATTR_IFINDEX, uint32(i.Index)))
	}
	return errors.Join(err, os.Remove(madeFile(name)))
}

// at returns the networks with a name that the last look around found, the
// strongest first.
func (c *conn) at(index uint32, ssid string) []api.WifiFound {
	all, _ := c.found(index)
	return slices.DeleteFunc(all, func(f api.WifiFound) bool { return f.Ssid != ssid })
}

// clientChannel waits for the client next to an access point and returns its
// channel, or else that of the network it looks for.
func (c *conn) clientChannel(p Plan) (band string, channel int, ok bool) {
	var index uint32
	for range 40 {
		if x, err := c.card(p.Client); err == nil {
			i := x.find(p.Client)
			index = i.Index
			if i.MHz > 0 && control(false, p.Client, "STATUS")["wpa_state"] == "COMPLETED" {
				return bandOf(i.MHz), numberOf(i.MHz), true
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if near := c.at(index, p.ClientSSID); len(near) > 0 {
		return near[0].Band, near[0].Channel, true
	}
	return "", 0, false
}

// Follow ends an access point when the network of the client on the same card
// is only on another channel. Its service starts it again, on that channel. A
// client can't join there before, because the card has one channel for both.
func Follow(file string) error {
	var p Plan
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		return err
	}
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.close()
	for away := 0; ; time.Sleep(3 * time.Second) {
		x, err := c.card(p.Interface)
		if err != nil {
			return err
		}
		if x.together(len(p.Networks)).channels != 1 {
			return nil
		}
		ap, client := x.find(p.Interface), x.find(p.Client)
		if client == nil || ap.MHz == 0 || control(true, p.Interface, "STATUS")["state"] != "ENABLED" {
			away = 0
			continue
		}
		near := c.at(client.Index, p.ClientSSID)
		if len(near) == 0 || control(false, p.Client, "STATUS")["wpa_state"] == "COMPLETED" ||
			slices.ContainsFunc(near, func(f api.WifiFound) bool { return f.Band == bandOf(ap.MHz) && f.Channel == numberOf(ap.MHz) }) {
			away = 0
			continue
		}
		if away++; away < 3 {
			continue
		}
		fmt.Printf("%s is on channel %d of %s GHz, so the access point moves there\n", p.ClientSSID, near[0].Channel, near[0].Band)
		controlText(true, p.Interface, "TERMINATE")
		away = 0
	}
}

// four remembers for each card whether a client on it can be in a bridge.
var four = struct {
	sync.Mutex
	of map[uint32]bool
}{of: map[uint32]bool{}}

// fourAddress tries whether a client can be in a bridge, because the kernel
// does not list that. It refuses a new interface when the card can't.
func (c *conn) fourAddress(x Card) bool {
	four.Lock()
	defer four.Unlock()
	if can, ok := four.of[x.index]; ok {
		return can
	}
	if !x.Client {
		return false
	}
	const name = "kvguard-try"
	_, err := c.ask(unix.NL80211_CMD_NEW_INTERFACE, 0, u32(unix.NL80211_ATTR_WIPHY, x.index), text(unix.NL80211_ATTR_IFNAME, name),
		u32(unix.NL80211_ATTR_IFTYPE, unix.NL80211_IFTYPE_STATION), attr{unix.NL80211_ATTR_4ADDR, []byte{1}})
	if err == nil {
		if i, err := net.InterfaceByName(name); err == nil {
			_, _ = c.ask(unix.NL80211_CMD_DEL_INTERFACE, 0, u32(unix.NL80211_ATTR_IFINDEX, uint32(i.Index)))
		}
	} else if !errors.Is(err, unix.EOPNOTSUPP) {
		return true // not known, so its service finds out
	}
	four.of[x.index] = err == nil
	return err == nil
}
