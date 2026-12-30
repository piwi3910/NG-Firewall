// Package dslite keeps the tunnel to a provider up that carries IPv4 over its
// IPv6 network (Dual-Stack Lite, RFC 6333). Linux does not follow a change of
// either address by itself.
package dslite

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

const (
	tick = 5 * time.Second
	// lookup is how often the name of the far end is asked for again.
	lookup = 10 * time.Minute
	// inside is the address every customer has in the tunnel.
	inside = "192.0.0.2/29"
	// metric lets every other way to the IPv4 internet go first.
	metric = "2048"
	// headers is what the tunnel adds to each packet.
	headers = 40
)

type ends struct {
	remote, local netip.Addr
	mtu           int
}

// Manager runs the tunnel of the running configuration.
type Manager struct {
	Config func() model.Config

	run     func(ctx context.Context, args ...string) ([]byte, error) // ip
	resolve func(ctx context.Context, name string) ([]netip.Addr, error)

	name   string // the interface we made
	far    string // what remote was found for
	remote netip.Addr
	asked  time.Time
	last   string // error that was reported
}

// New returns a manager for the configuration that config gives.
func New(config func() model.Config) *Manager {
	return &Manager{Config: config, run: ip, resolve: func(ctx context.Context, name string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip6", name)
	}}
}

func ip(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "ip", args...).Output()
	if e, ok := err.(*exec.ExitError); ok {
		return nil, fmt.Errorf("ip %s: %s", strings.Join(args, " "), strings.TrimSpace(string(e.Stderr)))
	}
	return out, err
}

// Run works until ctx ends. The tunnel stays when only this program stops.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		m.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) step(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c := m.Config()
	n := slices.IndexFunc(c.Interfaces, func(i api.Interface) bool { return i.Type == api.InterfaceTypeDslite })
	if m.name != "" && (n < 0 || c.Interfaces[n].Name != m.name) {
		if _, err := m.run(ctx, "link", "del", m.name); err != nil {
			slog.Debug("removing a DS-Lite tunnel", "error", err)
		}
		m.name = ""
	}
	if n < 0 {
		return
	}
	err := m.keep(ctx, c.Interfaces[n])
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text != "" && text != m.last {
		slog.Warn("no IPv4 over the IPv6 of the provider", "interface", c.Interfaces[n].Name, "error", text)
	}
	m.last = text
}

func (m *Manager) keep(ctx context.Context, i api.Interface) error {
	t := model.TunnelOf(i)
	m.name = i.Name
	if err := m.find(ctx, model.Str(t.Remote)); err != nil {
		return err
	}
	want, err := m.want(ctx, i)
	if err != nil {
		return err
	}
	out, err := m.run(ctx, "-j", "-d", "link", "show", "type", "ip6tnl")
	if err != nil {
		return err
	}
	have, there, err := current(out, i.Name)
	if err != nil {
		return err
	}
	if !there || have != want {
		verb := "change"
		if !there {
			verb = "add"
		}
		if _, err := m.run(ctx, "-6", "tunnel", verb, i.Name, "mode", "ipip6", "remote", want.remote.String(), "local", want.local.String(), "encaplimit", "none", "ttl", "64"); err != nil {
			return err
		}
		if _, err := m.run(ctx, "link", "set", i.Name, "mtu", fmt.Sprint(want.mtu), "up"); err != nil {
			return err
		}
		slog.Info("IPv4 goes over the IPv6 of the provider", "interface", i.Name, "remote", want.remote, "local", want.local)
	}
	// These change nothing when they are there already.
	if _, err := m.run(ctx, "-4", "address", "replace", inside, "dev", i.Name); err != nil {
		return err
	}
	_, err = m.run(ctx, "-4", "route", "replace", "default", "dev", i.Name, "metric", metric)
	return err
}

// find looks up the far end. An address that worked stays when a later
// question gets no answer.
func (m *Manager) find(ctx context.Context, far string) error {
	if a, err := netip.ParseAddr(far); err == nil {
		m.far, m.remote = far, a
		return nil
	}
	if far == m.far && m.remote.IsValid() && time.Since(m.asked) < lookup {
		return nil
	}
	as, err := m.resolve(ctx, far)
	if err == nil && len(as) > 0 {
		slices.SortFunc(as, netip.Addr.Compare)
		m.asked = time.Now()
		if far != m.far || !slices.Contains(as, m.remote) {
			m.remote = as[0]
		}
		m.far = far
		return nil
	}
	if far == m.far && m.remote.IsValid() {
		return nil
	}
	return fmt.Errorf("the name %s has no IPv6 address, or the DNS service does not answer", far)
}

// want asks the kernel which address and interface lead to the far end.
func (m *Manager) want(ctx context.Context, i api.Interface) (ends, error) {
	out, err := m.run(ctx, "-j", "-6", "route", "get", m.remote.String())
	if err != nil {
		return ends{}, fmt.Errorf("there is no way to %s: %w", m.remote, err)
	}
	var rs []struct{ Prefsrc, Src, Dev, Type string }
	if err := json.Unmarshal(out, &rs); err != nil || len(rs) == 0 || rs[0].Dev == "" || rs[0].Dev == i.Name || rs[0].Type == "unreachable" {
		return ends{}, fmt.Errorf("there is no way to %s", m.remote)
	}
	e := ends{remote: m.remote, mtu: 1500 - headers}
	if l := model.Str(model.TunnelOf(i).Local); l != "" {
		e.local, _ = netip.ParseAddr(l)
	} else {
		e.local, _ = netip.ParseAddr(rs[0].Prefsrc)
	}
	if !e.local.IsValid() || e.local.IsLinkLocalUnicast() {
		return ends{}, fmt.Errorf("this firewall has no IPv6 address from the provider yet")
	}
	if i.Mtu != nil {
		e.mtu = *i.Mtu
		return e, nil
	}
	var ls []struct{ Mtu int }
	if out, err := m.run(ctx, "-j", "link", "show", "dev", rs[0].Dev); err == nil && json.Unmarshal(out, &ls) == nil && len(ls) > 0 && ls[0].Mtu > 0 {
		e.mtu = max(ls[0].Mtu-headers, 1280)
	}
	return e, nil
}

// current finds the tunnel in the output of ip.
func current(out []byte, name string) (ends, bool, error) {
	var ls []struct {
		Ifname   string
		Mtu      int
		Flags    []string
		Linkinfo struct {
			Data struct{ Remote, Local string } `json:"info_data"`
		}
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		return ends{}, false, nil
	}
	if err := json.Unmarshal(out, &ls); err != nil {
		return ends{}, false, fmt.Errorf("cannot read the tunnels: %w", err)
	}
	for _, l := range ls {
		if l.Ifname != name {
			continue
		}
		e := ends{}
		if slices.Contains(l.Flags, "UP") { // else it is set up again
			e.mtu = l.Mtu
			e.remote, _ = netip.ParseAddr(l.Linkinfo.Data.Remote)
			e.local, _ = netip.ParseAddr(l.Linkinfo.Data.Local)
		}
		return e, true, nil
	}
	return ends{}, false, nil
}
