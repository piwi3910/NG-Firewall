package diag

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// wayOut is what a policy route decides.
type wayOut struct {
	iface   string // empty follows the routing table
	all     bool   // also where a more specific route leads
	step    string
	stopped string // why the traffic goes nowhere
}

// chooseWay follows the first policy route that matches, like the chain
// route_new and the lookup rules in internal/render.
func chooseWay(c model.Config, sys System, matches func(api.PolicyRoute) bool, dst netip.Addr) *wayOut {
	up := func(iface string) bool { return sys.Up == nil || sys.Up(iface) }
	var decided *wayOut // by a policy without a way out
	for _, r := range model.List(c.PolicyRoutes) {
		if model.Bool(r.Disabled) || decided != nil && !model.ByTag(r) || !matches(r) {
			continue
		}
		w := &wayOut{all: model.Replaces(r)}
		who := func(name string) string {
			s := model.SteeringOf(r)
			switch {
			case s == "":
				return who(name)
			case model.ByTag(r):
				return "Steering rule " + s
			}
			return "Steering rule " + s + ", for the bandwidth of policy " + model.PolicyOf(name) + ","
		}
		strict := func() *wayOut {
			if model.Bool(r.Strict) {
				w.step = fmt.Sprintf("%s allows no other way", who(r.Name))
				w.stopped = fmt.Sprintf("The way out of %s does not work now, and it is strict", lower(who(r.Name)))
			} else {
				w.step = fmt.Sprintf("%s has no way out that works now, so the routing table decides", who(r.Name))
			}
			return w
		}
		if model.Bool(r.Normal) {
			w.all, w.step = true, fmt.Sprintf("%s leaves it to the routing table", who(r.Name))
			if model.Passes(r) {
				decided = w
				continue
			}
			return w
		}
		if !model.Steered(r) {
			iface, gw := model.WayOut(c, r)
			if gw.IsValid() && gw.Is4() != dst.Is4() {
				continue // a gateway takes only its own kind of packets
			}
			if iface == "" || !up(iface) {
				return strict()
			}
			w.iface, w.step = iface, fmt.Sprintf("%s sends it out on %s", who(r.Name), iface)
			if gw.IsValid() {
				w.step += " to " + gw.String()
			}
			return w
		}
		choice := sys.Steering.Routes[r.Name]
		ways := choice.Internet4
		if dst.Is6() {
			ways = choice.Internet6
		}
		if model.Str(r.Site) != "" {
			ways = choice.Everything
		} else {
			for _, s := range model.OtherSites(c) {
				if slices.ContainsFunc(s.Networks, func(p netip.Prefix) bool { return p.Contains(dst) }) {
					ways, w.all = choice.Sites[s.Site], true
				}
			}
		}
		if len(ways) == 0 {
			return strict()
		}
		var names []string
		for _, x := range ways {
			names = append(names, cmp.Or(x.Tunnel, x.Line))
		}
		w.iface = interfaceOf(c, ways[0])
		w.step = fmt.Sprintf("%s sends it over %s", who(r.Name), strings.Join(names, " or "))
		return w
	}
	return decided
}

func lower(s string) string { return strings.ToLower(s[:1]) + s[1:] }

func interfaceOf(c model.Config, w render.Way) string {
	if w.Tunnel != "" {
		return w.Tunnel
	}
	for _, l := range model.SdwanLines(c) {
		if l.Name == w.Line {
			return l.Interface
		}
	}
	return ""
}
