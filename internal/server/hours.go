package server

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// refreshAfter is how often the moments in the rules are worked out again. They
// reach many days further.
const refreshAfter = 6 * time.Hour

// Hours looks after policies that hold only at certain times. The rules know the
// moments themselves, but they only decide about new connections. When a policy
// that allows traffic ends, or one that refuses it begins, Hours ends the
// connections that it is about. What another policy allows starts again by itself.
type Hours struct {
	contents   func(model.Config) objects.Contents
	neighbours func(context.Context) map[string]string
	cut        func(context.Context, func(diag.Tracked) bool) ([]diag.Tracked, error)
	refresh    func()
	now        func() time.Time

	holds map[string]bool
	fresh time.Time // when the moments were worked out
	last  time.Time
}

// Hours returns a new follower.
func (s *Server) Hours() *Hours {
	return &Hours{contents: s.engine.Contents, neighbours: hardware, cut: diag.CutThese, refresh: s.engine.RefreshSets, now: time.Now}
}

// Follow looks at the clock for c, the running configuration.
func (h *Hours) Follow(ctx context.Context, c model.Config) {
	// Without the part that goes on when somebody sets the clock.
	now := h.now().Round(0)
	if len(model.UsedTimes(c)) == 0 {
		h.holds, h.fresh = nil, time.Time{}
		return
	}
	switch jump := now.Sub(h.last); {
	case h.fresh.IsZero():
		h.fresh = now // the rules were just loaded
	case now.Sub(h.fresh) > refreshAfter || now.Before(h.fresh) || jump > time.Hour:
		h.refresh()
		h.fresh = now
	}
	h.last = now

	holds := map[string]bool{}
	var turned []api.Policy
	for _, p := range c.Policies {
		if len(model.List(p.During)) == 0 || model.Bool(p.Disabled) || p.Action == api.PolicyActionContinue {
			continue
		}
		is := model.Holds(c, p.During, now)
		holds[p.Name] = is
		// Traffic that was allowed is what must end.
		if was, known := h.holds[p.Name]; known && was != is && is != (p.Action == api.PolicyActionAllow) {
			turned = append(turned, p)
		}
	}
	h.holds = holds
	if len(turned) == 0 {
		return
	}
	contents, cards := h.contents(c), h.neighbours(ctx)
	_, err := h.cut(ctx, func(e diag.Tracked) bool {
		return slices.ContainsFunc(turned, func(p api.Policy) bool { return about(c, contents, cards, p, e) })
	})
	if err != nil {
		slog.Error("connections may go on after the time of a policy", "error", err)
	}
}

// about reports whether p can be what decided about a connection. It leaves out
// what the connection does not tell, such as the app.
func about(c model.Config, contents objects.Contents, cards map[string]string, p api.Policy, e diag.Tracked) bool {
	in := func(names []string, a netip.Addr) bool {
		return slices.ContainsFunc(names, func(n string) bool { return ipset.Contains(contents[n], a) })
	}
	card := strings.ToLower(cards[e.Source.String()])
	owns := func(macs []string) bool {
		return card != "" && slices.ContainsFunc(macs, func(m string) bool { return strings.EqualFold(m, card) })
	}
	if l := model.List(p.Users); len(l) > 0 && !in([]string{render.PolicyUsers(p.Name)}, e.Source) && !owns(render.UserMACs(c, p)) {
		return false
	}
	if l := model.List(p.Sources); len(l) > 0 && !in(l, e.Source) && !slices.ContainsFunc(l, func(n string) bool { return owns(objects.MACs(c, n)) }) {
		return false
	}
	if l := model.List(p.Destinations); len(l) > 0 && !in(l, e.Dest) {
		return false
	}
	if z := model.ZoneOf(c, e.Source); z != "" && p.From != "" && z != p.From {
		return false
	}
	if z := model.ZoneOf(c, e.Dest); z != "" && p.To != "" && p.To != model.Firewall && z != p.To {
		return false
	}
	return diag.Serves(c, model.List(p.Services), e.Protocol, e.DstPort)
}
