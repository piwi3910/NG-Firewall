package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
)

// metric is above that of all other routes, so a mobile connection is used
// only when nothing else is there.
const metric = "200000"

// halves together cover all addresses. As the more specific routes they win
// from a default route that still exists but leads nowhere.
var halves = []string{"0.0.0.0/1", "128.0.0.0/1"}

func ip(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "ip", args...).Output()
	if e, ok := err.(*exec.ExitError); ok {
		return nil, fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(e.Stderr)))
	}
	return out, err
}

// setUp gives the interface the address of the data connection.
func setUp(ctx context.Context, dev string, b bearer, mtu int) error {
	if mtu == 0 {
		mtu = int(b.mtu)
	}
	if mtu >= 576 {
		if _, err := ip(ctx, "link", "set", dev, "mtu", fmt.Sprint(mtu)); err != nil {
			return err
		}
	}
	// Removing the address would end all connections that use it.
	have, err := addresses(ctx, dev)
	if err != nil {
		return err
	}
	if local, _, _ := strings.Cut(b.address, "/"); !slices.Equal(have, []string{local}) {
		if _, err := ip(ctx, "-4", "address", "flush", "dev", dev); err != nil {
			return err
		}
	}
	for _, a := range [][]string{
		{"link", "set", dev, "up"},
		{"address", "replace", b.address, "dev", dev},
		{"route", "replace", "default", "dev", dev, "metric", metric},
	} {
		if _, err := ip(ctx, a...); err != nil {
			return err
		}
	}
	return nil
}

// tearDown takes the interface out of use. It can be gone already.
func tearDown(ctx context.Context, dev string) {
	for _, a := range [][]string{{"-4", "address", "flush", "dev", dev}, {"link", "set", dev, "down"}} {
		if _, err := ip(ctx, a...); err != nil {
			slog.Debug("taking down a mobile connection", "error", err)
		}
	}
}

// take sends all internet traffic over dev, also while another default route
// exists, or stops doing so.
func take(ctx context.Context, dev string, on bool) error {
	for _, n := range halves {
		if on {
			if _, err := ip(ctx, "route", "replace", n, "dev", dev, "metric", metric); err != nil {
				return err
			}
		} else if _, err := ip(ctx, "route", "del", n, "dev", dev, "metric", metric); err != nil {
			slog.Debug("returning from a mobile connection", "error", err)
		}
	}
	return nil
}

type route struct {
	Dst      string
	Dev      string
	Flags    []string
	Nexthops []struct {
		Dev   string
		Flags []string
	}
}

// others returns the interfaces, except those in own, that have a default
// route, and those of them that have a link.
func others(ctx context.Context, own []string) (all, live []string, err error) {
	b, err := ip(ctx, "-j", "-4", "route", "show", "default", "table", "main")
	if err != nil {
		return nil, nil, err
	}
	return defaults(b, own)
}

func defaults(b []byte, own []string) (all, live []string, err error) {
	var rs []route
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, nil, err
	}
	add := func(dev string, flags []string) {
		if dev == "" || slices.Contains(own, dev) {
			return
		}
		all = append(all, dev)
		if !slices.Contains(flags, "linkdown") && !slices.Contains(flags, "dead") {
			live = append(live, dev)
		}
	}
	for _, r := range rs {
		add(r.Dev, r.Flags)
		for _, h := range r.Nexthops {
			add(h.Dev, h.Flags)
		}
	}
	return all, live, nil
}

// forget ends the connections that left through these interfaces with their
// address, so that they start again over the new way at once.
func forget(ctx context.Context, devs []string) {
	for _, d := range devs {
		as, _ := addresses(ctx, d) // the interface can be gone
		for _, a := range as {
			// It fails when there are none.
			_ = exec.CommandContext(ctx, "conntrack", "-D", "-q", a).Run()
		}
	}
}

// addresses returns the IPv4 addresses of an interface.
func addresses(ctx context.Context, dev string) ([]string, error) {
	b, err := ip(ctx, "-j", "-4", "address", "show", "dev", dev)
	if err != nil {
		return nil, err
	}
	var ls []struct {
		AddrInfo []struct{ Local string } `json:"addr_info"`
	}
	if err := json.Unmarshal(b, &ls); err != nil {
		return nil, err
	}
	var out []string
	for _, l := range ls {
		for _, a := range l.AddrInfo {
			if a.Local != "" {
				out = append(out, a.Local)
			}
		}
	}
	return out, nil
}
