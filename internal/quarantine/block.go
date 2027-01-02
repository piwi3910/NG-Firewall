package quarantine

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Senders on the internet that try to get in are blocked with the same list,
// state and rules of releasing as devices in quarantine. No alert goes out for
// one, because the internet is full of them.

// sender is what one attacker can easily have: an IPv4 address, or a whole
// network of IPv6.
func sender(a netip.Addr) netip.Prefix {
	bits := 64
	if a = a.Unmap().WithZone(""); a.Is4() {
		bits = 32
	}
	p, _ := a.Prefix(bits)
	return p
}

func senderID(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// parseSender reads an address, or a network from the list.
func parseSender(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil && p == sender(p.Addr()) {
		return p.Addr(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, refuse("%q is not an IP address", s)
	}
	return a.Unmap(), nil
}

// Failed takes an address, or a network of IPv6, with repeated failed sign-ins.
func (m *Manager) Failed(from string) {
	m.mu.Lock()
	b, on := model.BlockAttackers(m.c)
	m.mu.Unlock()
	if a, err := parseSender(from); err == nil {
		m.Report(Finding{Addr: a, Reason: SignIn, Text: "Repeated failed sign-ins to the firewall", quiet: true, block: on && model.Blocks(b, api.BlockAttackersReasonsSignIn)})
	}
}

func (m *Manager) putSender(ctx context.Context, c model.Config, f Finding, p Place, long time.Duration, by string) (Device, error) {
	d := Device{ID: "sender " + senderID(sender(f.Addr)), Addr: f.Addr, Blocked: sender(f.Addr), Interface: p.Interface, Reason: f.Reason, Text: f.Text, By: by}
	switch {
	case p.Own:
		return d, refuse("%s belongs to the firewall itself", f.Addr)
	case p.Gateway:
		return d, refuse("%s is a router that the firewall uses", f.Addr)
	case !slices.Contains(model.BlockInterfaces(c), p.Interface):
		return d, refuse("%s is not in a zone where the internet comes in", f.Addr)
	case !d.Blocked.IsSingleIP() && m.Near(ctx, d.Blocked):
		return d, refuse("%s is in the same network as the firewall itself", f.Addr)
	case m.excepted(c)(d, nil):
		return d, refuse("%s is an exception", f.Addr)
	}
	d, in, err := m.keep(d, long)
	if err == nil && !in {
		who := ""
		if by != "" {
			who = by + ": "
		}
		m.Note("sender-blocked", senderID(d.Blocked), fmt.Sprintf("%s is blocked until %s. %s%s", senderID(d.Blocked), d.Until.In(model.Location(c)).Format("2006-01-02 15:04"), who, d.Text))
	}
	return d, err
}

// Block blocks a sender for a person.
func (m *Manager) Block(ctx context.Context, address string, minutes *int, text, by string) (api.BlockedSender, error) {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	b, on := model.BlockAttackers(c)
	if !on {
		return api.BlockedSender{}, refuse("automatic blocks are off")
	}
	a, err := parseSender(address)
	if err != nil {
		return api.BlockedSender{}, err
	}
	p, err := m.Find(ctx, a)
	if err != nil {
		return api.BlockedSender{}, refuse("%s", err)
	}
	long := model.BlockTime(b)
	if minutes != nil {
		long = time.Duration(*minutes) * time.Minute
	}
	d, err := m.putSender(ctx, c, Finding{Addr: a, Reason: Manual, Text: cmp.Or(text, "Blocked by hand")}, p, long, by)
	if err != nil {
		return api.BlockedSender{}, err
	}
	return blocked(d), m.refresh(ctx)
}

// Unblock lets a sender back.
func (m *Manager) Unblock(ctx context.Context, address string) error {
	a, err := parseSender(address)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	id := "sender " + senderID(sender(a))
	m.mu.Lock()
	d, ok := m.state[id]
	if ok = ok && !d.Released && now.Before(d.Until); ok {
		d.Released, d.Until, d.Changed = true, now, now
		m.state[id] = d
		m.save()
	}
	m.mu.Unlock()
	if !ok {
		return ErrNotBlocked
	}
	return m.refresh(ctx)
}

func blocked(d Device) api.BlockedSender {
	out := api.BlockedSender{Address: senderID(d.Blocked), Reason: d.Reason, Text: d.Text, Since: d.Since, Until: d.Until}
	if d.By != "" {
		out.By = &d.By
	}
	return out
}

// Blocked lists the blocked senders.
func (m *Manager) Blocked() api.BlockedStatus {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	_, on := model.BlockAttackers(c)
	out := api.BlockedStatus{Enabled: on, Senders: []api.BlockedSender{}}
	if !on {
		return out
	}
	excepted := m.excepted(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.active(c, excepted, time.Now()) {
		if d.Blocked.IsValid() {
			out.Senders = append(out.Senders, blocked(d))
		}
	}
	slices.SortFunc(out.Senders, func(a, b api.BlockedSender) int {
		return cmp.Or(b.Since.Compare(a.Since), strings.Compare(a.Address, b.Address))
	})
	return out
}

// IsBlocked reports whether c drops everything from a.
func (m *Manager) IsBlocked(c model.Config, a netip.Addr) bool {
	if _, on := model.BlockAttackers(c); !on {
		return false
	}
	excepted := m.excepted(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.active(c, excepted, time.Now())["sender "+senderID(sender(a))]
	return ok && d.Blocked.Contains(a)
}
