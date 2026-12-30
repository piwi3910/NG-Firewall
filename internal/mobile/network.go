package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// metric is above that of all other routes, so a mobile connection is used
// only when nothing else is there.
const metric = "200000"

// A mobile connection that took over has its default route in a table of its
// own, which wins from the default route of the main table but not from its other
// routes. The rules come after those of policy routes, so that traffic which must
// use one way, such as a VPN, never leaves here. They come before SD-WAN's.
const (
	takenTable   = "19998"
	ruleSpecific = "32698"
	ruleTaken    = "32699"
)

func ip(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "ip", args...).Output()
	if e, ok := err.(*exec.ExitError); ok {
		return nil, fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(e.Stderr)))
	}
	return out, err
}

// whole lets a clean-up go on to its end when ctx ends. What it leaves behind
// would keep taking traffic.
func whole(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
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
	ctx, cancel := whole(ctx)
	defer cancel()
	for _, a := range [][]string{{"-4", "address", "flush", "dev", dev}, {"link", "set", dev, "down"}} {
		if _, err := ip(ctx, a...); err != nil {
			slog.Debug("taking down a mobile connection", "error", err)
		}
	}
}

// take sends all internet traffic over dev, also while another default route
// exists, or stops doing so.
func take(ctx context.Context, dev string, on bool) error {
	if !on {
		ctx, cancel := whole(ctx)
		defer cancel()
		// It fails when the interface went down, which removes the route too.
		if _, err := ip(ctx, "-4", "route", "del", "default", "dev", dev, "table", takenTable); err != nil {
			slog.Debug("returning from a mobile connection", "error", err)
		}
		return nil
	}
	if _, err := ip(ctx, "-4", "route", "replace", "default", "dev", dev, "table", takenTable); err != nil {
		return err
	}
	// Without the route, these rules change nothing, so they can stay.
	for _, r := range [][]string{
		{"priority", ruleSpecific, "lookup", "main", "suppress_prefixlength", "0"},
		{"priority", ruleTaken, "lookup", takenTable},
	} {
		have, err := ip(ctx, "-4", "rule", "show", "priority", r[1])
		if err != nil {
			return err
		}
		if len(have) > 0 {
			continue
		}
		if _, err := ip(ctx, append([]string{"-4", "rule", "add"}, r...)...); err != nil {
			return err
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
