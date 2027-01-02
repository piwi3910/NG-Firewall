package wifi

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Conf is where the settings of the program that drives a card go.
func Conf(name string) string { return filepath.Join(Dir, name+".conf") }

func problemFile(name string) string { return filepath.Join(Dir, name+".problem") }

// Prepare makes the card ready for a plan and writes the settings for the
// program that drives it. What stands in the way is kept for the status.
func Prepare(file string) error {
	var p Plan
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		return err
	}
	for _, d := range []string{Dir, filepath.Join(Dir, "ap"), filepath.Join(Dir, "client")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if err := prepare(p); err != nil {
		return errors.Join(err, os.WriteFile(problemFile(p.Interface), []byte(err.Error()), 0o600))
	}
	if err := os.Remove(problemFile(p.Interface)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func prepare(p Plan) error {
	c, err := dial()
	if err != nil {
		return err
	}
	defer c.close()
	card := p.Interface
	if p.Card != "" {
		card = p.Card
	}
	x, err := c.card(card)
	if err != nil {
		return err
	}
	for _, name := range []string{p.Client, p.Card} {
		if name == "" {
			continue
		}
		if x.together(1).channels == 0 {
			return errNotBoth
		}
		if p.Card != "" {
			name = p.Interface
		}
		if err := c.addClient(x, name); err != nil {
			return fmt.Errorf("the card does not take a second interface: %w", err)
		}
	}
	if err := unblock(card); err != nil {
		return err
	}
	if err := c.setCountry(p.Country); err != nil {
		return err
	}
	// The country changes what it can do.
	if x, err = c.card(p.Interface); err != nil {
		return err
	}
	i := *x.find(p.Interface)
	if !p.AccessPoint {
		if !x.Client {
			return errors.New("this card cannot be a client")
		}
		if err := c.become(i, unix.NL80211_IFTYPE_STATION, p.FourAddress); err != nil {
			return err
		}
		// Saving power delays every packet, and a firewall has mains power.
		_, _ = c.ask(unix.NL80211_CMD_SET_POWER_SAVE, 0, u32(unix.NL80211_ATTR_IFINDEX, i.Index), u32(unix.NL80211_ATTR_PS_STATE, unix.NL80211_PS_DISABLED))
		return store.Write(Conf(p.Interface), []byte(supplicant(p)), 0o600)
	}
	follows := false
	if p.Client != "" && x.together(len(p.Networks)).channels == 1 {
		// Both have to use one channel, and a client can't choose it.
		if band, channel, ok := c.clientChannel(p); ok {
			follows = true
			if band != p.Band {
				p.Width = 80
				if band == Band2 {
					p.Width = 20
				}
			}
			p.Band, p.Channel = band, channel
		}
	}
	conf, err := x.hostapd(p)
	if follows && err == nil && p.Band == Band6 && slices.ContainsFunc(p.Networks, func(n Network) bool { return n.Security == Mixed || n.Security == WPA2 }) {
		err = errors.New("on 6 GHz, an access point needs the security wpa3")
	}
	if follows && err != nil {
		err = fmt.Errorf("the card has one channel for both, and the client uses channel %d on %s GHz: %w", p.Channel, p.Band, err)
	}
	if err != nil {
		return err
	}
	if err := c.become(i, unix.NL80211_IFTYPE_AP, false); err != nil {
		return err
	}
	return store.Write(Conf(p.Interface), []byte(conf), 0o600)
}

// unblock turns the radio on when software turned it off.
func unblock(name string) error {
	found, _ := filepath.Glob(filepath.Join("/sys/class/net", name, "phy80211/rfkill*"))
	for _, f := range found {
		if word(f+"/hard") == "1" {
			return errors.New("a switch or a setting in the BIOS of this machine turns the radio off")
		}
		if word(f+"/soft") == "1" {
			if err := os.WriteFile(f+"/soft", []byte("0"), 0o644); err != nil {
				return fmt.Errorf("the radio is off and does not turn on: %w", err)
			}
		}
	}
	return nil
}

func word(file string) string {
	b, _ := os.ReadFile(file)
	return strings.TrimSpace(string(b))
}

// Settle waits until an access point sends, or a client with four addresses is
// connected, and then lets the network service set the interface up again: an
// access point and a bridge get in its way before.
func Settle(file string) error {
	var p Plan
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil || !p.AccessPoint && !p.FourAddress {
		return err
	}
	for range 40 {
		if s := control(p.AccessPoint, p.Interface, "STATUS"); s["state"] == "ENABLED" || s["wpa_state"] == "COMPLETED" {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	var errs []error
	for _, n := range p.Networks {
		if out, err := exec.Command("networkctl", "reconfigure", n.Interface).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("networkctl: %w: %s", err, out))
		}
	}
	return errors.Join(errs...)
}
