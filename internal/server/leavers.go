package server

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Leavers ends the connections of a device that no longer belongs to the users
// of a policy, for example because its user was turned off, expired or signed
// out. The rules only decide about new connections, so the others would go on.
// What another policy allows starts again by itself.
type Leavers struct {
	contents   func(model.Config) objects.Contents
	neighbours func(context.Context) map[string]string
	cut        func(context.Context, func(netip.Addr) bool) error

	before map[string]members
	again  []ipset.Range
}

// members are the devices of the users of one policy.
type members struct {
	addrs []ipset.Range
	macs  []string
}

// Leavers returns a new follower.
func (s *Server) Leavers() *Leavers {
	return &Leavers{contents: s.engine.Contents, neighbours: hardware, cut: diag.Cut}
}

// Follow compares c, the running configuration, with the last look.
func (l *Leavers) Follow(ctx context.Context, c model.Config) {
	now := map[string]members{}
	var contents objects.Contents
	for _, p := range c.Policies {
		if len(model.List(p.Users)) == 0 || model.Bool(p.Disabled) || p.Action != api.PolicyActionAllow {
			continue
		}
		if contents == nil {
			contents = l.contents(c)
		}
		now[p.Name] = members{contents[render.PolicyUsers(p.Name)], render.UserMACs(c, p)}
	}
	var gone []ipset.Range
	var macs []string
	for name, old := range l.before {
		n, ok := now[name]
		if !ok {
			continue // the policy itself went, as when any other does
		}
		for _, m := range old.macs {
			if !slices.Contains(n.macs, m) {
				macs = append(macs, m)
			}
		}
		for _, r := range old.addrs {
			// Every range is made of single devices, of which there are few.
			for a := r.From; a.IsValid() && a.Compare(r.To) <= 0; a = a.Next() {
				if !ipset.Contains(n.addrs, a) {
					gone = append(gone, ipset.Range{From: a, To: a})
				}
			}
		}
	}
	l.before = now
	if len(macs) > 0 {
		for addr, mac := range l.neighbours(ctx) {
			if a, err := netip.ParseAddr(addr); err == nil && slices.Contains(macs, mac) {
				gone = append(gone, ipset.Range{From: a, To: a})
			}
		}
	}
	// Twice, because the lists in the kernel can be a moment behind, and then a
	// connection comes back at once.
	ends := ipset.Merge(slices.Concat(gone, l.again))
	l.again = gone
	if len(ends) == 0 {
		return
	}
	if err := l.cut(ctx, func(a netip.Addr) bool { return ipset.Contains(ends, a) }); err != nil {
		slog.Error("connections of a user without access may go on", "error", err)
	}
}
