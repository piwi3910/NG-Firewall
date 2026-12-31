package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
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
	if _, err := ip(ctx, "link", "set", dev, "up"); err != nil {
		return err
	}
	if err := setUpSix(ctx, dev, b.six); err != nil {
		if b.address == "" {
			return err
		}
		slog.Warn("the mobile connection has no IPv6", "interface", dev, "error", err)
	}
	if b.address == "" {
		return nil
	}
	// Removing the address would end all connections that use it.
	have, err := addresses(ctx, dev, "-4")
	if err != nil {
		return err
	}
	if local, _, _ := strings.Cut(b.address, "/"); !slices.Equal(have, []string{local}) {
		if _, err := ip(ctx, "-4", "address", "flush", "dev", dev); err != nil {
			return err
		}
	}
	for _, a := range [][]string{
		{"address", "replace", b.address, "dev", dev},
		{"route", "replace", "default", "dev", dev, "metric", metric},
	} {
		if _, err := ip(ctx, a...); err != nil {
			return err
		}
	}
	return nil
}

// setUpSix gives the interface its IPv6 address. There is no route in the main
// table: the mobile connection gets IPv6 traffic only when it takes over.
func setUpSix(ctx context.Context, dev string, s six) error {
	if s.address == "" {
		_, err := ip(ctx, "-6", "address", "flush", "dev", dev, "scope", "global")
		return err
	}
	if err := listen(dev, s); err != nil {
		return err
	}
	own, err := netip.ParsePrefix(s.address)
	if err != nil {
		return err
	}
	if s.ask {
		// The network tells the first half, the modem the second.
		b := own.Addr().As16()
		clear(b[:8])
		if _, err := ip(ctx, "token", "set", netip.AddrFrom16(b).String(), "dev", dev); err != nil {
			return err
		}
	}
	_, err = ip(ctx, "-6", "address", "replace", s.address, "dev", dev, "nodad")
	return err
}

// listen makes the kernel follow what the network announces, if s needs that.
func listen(dev string, s six) error {
	ask := "0"
	if s.ask {
		ask = "2" // also on a router
	}
	for _, v := range [][2]string{{"disable_ipv6", "0"}, {"accept_ra_defrtr", "0"}, {"autoconf", "1"}, {"accept_ra", ask}} {
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+dev+"/"+v[0], []byte(v[1]), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// tearDown takes the interface out of use. It can be gone already.
func tearDown(ctx context.Context, dev string) {
	ctx, cancel := whole(ctx)
	defer cancel()
	for _, a := range [][]string{{"-4", "address", "flush", "dev", dev}, {"-6", "address", "flush", "dev", dev}, {"link", "set", dev, "down"}} {
		if _, err := ip(ctx, a...); err != nil {
			slog.Debug("taking down a mobile connection", "error", err)
		}
	}
}

// take sends all internet traffic over dev, also while another default route
// exists, or stops doing so.
func take(ctx context.Context, dev string, b bearer, on bool) error {
	if !on {
		ctx, cancel := whole(ctx)
		defer cancel()
		for _, family := range []string{"-4", "-6"} {
			// It fails when the interface went down, which removes the route too.
			if _, err := ip(ctx, family, "route", "del", "default", "dev", dev, "table", takenTable); err != nil {
				slog.Debug("returning from a mobile connection", "error", err)
			}
		}
		return nil
	}
	if b.address != "" {
		if err := takeFamily(ctx, "-4", "default", "dev", dev); err != nil {
			return err
		}
	}
	if b.six.address == "" {
		return nil
	}
	way := []string{"default", "dev", dev}
	if b.six.gateway != "" {
		way = []string{"default", "via", b.six.gateway, "dev", dev, "onlink"}
	}
	if err := takeFamily(ctx, "-6", way...); err != nil {
		if b.address == "" {
			return err
		}
		slog.Warn("IPv6 does not go over the mobile connection", "interface", dev, "error", err)
	}
	return nil
}

func takeFamily(ctx context.Context, family string, way ...string) error {
	if _, err := ip(ctx, append(append([]string{family, "route", "replace"}, way...), "table", takenTable)...); err != nil {
		return err
	}
	// Without the route, these rules change nothing, so they can stay.
	for _, r := range [][]string{
		{"priority", ruleSpecific, "lookup", "main", "suppress_prefixlength", "0"},
		{"priority", ruleTaken, "lookup", takenTable},
	} {
		have, err := ip(ctx, family, "rule", "show", "priority", r[1])
		if err != nil {
			return err
		}
		if len(have) > 0 {
			continue
		}
		if _, err := ip(ctx, append([]string{family, "rule", "add"}, r...)...); err != nil {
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
		for _, family := range []string{"-4", "-6"} {
			as, _ := addresses(ctx, d, family) // the interface can be gone
			for _, a := range as {
				// It fails when there are none.
				_ = exec.CommandContext(ctx, "conntrack", "-D", "-f", map[string]string{"-4": "ipv4", "-6": "ipv6"}[family], "-q", a).Run()
			}
		}
	}
}

// addresses returns the IPv4 (-4) or IPv6 (-6) addresses of an interface.
func addresses(ctx context.Context, dev, family string) ([]string, error) {
	b, err := ip(ctx, "-j", family, "address", "show", "dev", dev)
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
