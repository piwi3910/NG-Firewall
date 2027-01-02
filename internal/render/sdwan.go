package render

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Way is a line or a tunnel that takes traffic. Tunnel is empty for a line.
type Way struct {
	Line   string
	Tunnel string // interface name
	Weight int
}

// Choice is what a policy route sends its traffic over now. Without ways the
// traffic follows the routing table.
type Choice struct {
	Sites      map[string][]Way // to the networks of each other site
	Internet4  []Way
	Internet6  []Way
	Everything []Way // of a policy route that goes through a hub
}

// Dead is a tunnel that does not work. All sites are behind it if Site is empty.
type Dead struct{ Tunnel, Site string }

// Steering is what the measurements of SD-WAN lead to. It changes while the
// configuration stays the same.
type Steering struct {
	Routes map[string]Choice // by the name of the policy route
	Dead   []Dead
	// Accelerated are the sites whose firewall takes accelerated connections.
	Accelerated []string
}

// linePath is the way out over a line.
func linePath(l api.SdwanLine, all, strict bool) path {
	return path{iface: l.Interface, gw: model.Gateway(l), all: all, strict: strict}
}

func tunnelPath(name string, all bool) path { return path{iface: name, all: all, tunnel: true} }

// underlay is the way out of what must use one line and no other: tunnels
// between sites and measurements.
func underlay(l api.SdwanLine) path { return linePath(l, true, true) }

// sdwanPaths lists the ways out that SD-WAN needs.
func sdwanPaths(c model.Config) []path {
	var out []path
	links := model.Overlay(c)
	for _, l := range model.SdwanLines(c) {
		out = append(out, underlay(l))
	}
	for _, l := range links {
		out = append(out, tunnelPath(l.Name, true))
	}
	for _, r := range model.List(c.PolicyRoutes) {
		if !model.Steered(r) {
			continue
		}
		all := len(model.List(r.Destinations)) > 0
		if model.Str(r.Site) != "" {
			for _, l := range links {
				out = append(out, tunnelPath(l.Name, all))
			}
			continue
		}
		for _, l := range model.LinesOf(c, r) {
			out = append(out, linePath(l, all, model.Bool(r.Strict)))
		}
	}
	return out
}

// LineMark is the packet mark that keeps packets of the firewall on a line,
// and LineTable the routing table that has its default route.
func LineMark(c model.Config, l api.SdwanLine) uint32 { return markOf(c, underlay(l)) }

// LineTable is the number of the routing table with only the default route of l.
func LineTable(c model.Config, l api.SdwanLine) int {
	return pathTable + int(LineMark(c, l)>>pathShift)
}

// TunnelMark is the packet mark that keeps packets in one tunnel.
func TunnelMark(c model.Config, name string) uint32 { return markOf(c, tunnelPath(name, true)) }

func markOf(c model.Config, want path) uint32 {
	for _, p := range paths(c) {
		if p.key() == want.key() {
			return p.mark()
		}
	}
	return 0
}

// overlayInput answers the measurements of other sites.
func overlayInput(c model.Config) []string {
	links := linkNames(c, func(model.OverlayLink) bool { return true })
	if len(links) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("iifname %s ip6 saddr %s icmpv6 type echo-request accept", quoted(links), model.SdwanPrefix)}
}

func linkNames(c model.Config, match func(model.OverlayLink) bool) []string {
	var out []string
	for _, l := range model.Overlay(c) {
		if match(l) {
			out = append(out, l.Name)
		}
	}
	return out
}

// hubLoop stops traffic that one hub sends back to the hubs, when none of them
// reaches the site it is for.
func (n *nft) hubLoop() {
	own, _ := model.OwnSite(n.c)
	hubs := linkNames(n.c, func(l model.OverlayLink) bool { return l.Hub > 0 })
	if model.Int(own.Hub) > 0 && len(hubs) > 0 {
		n.line("    iifname %s oifname %s drop", quoted(hubs), quoted(hubs))
	}
}

// slowPath matches connections that must not use the flow table. A connection
// in a tunnel can move to another one at any time, and the far side has to
// notice. The flow table would hide that.
func (n *nft) slowPath() string {
	var marks []string
	for _, p := range n.paths {
		if p.tunnel {
			marks = append(marks, fmt.Sprintf("%#x", p.mark()))
		}
	}
	if len(marks) == 0 {
		return ""
	}
	return fmt.Sprintf("ct mark and %#x != { %s } ", uint32(pathMask), strings.Join(marks, ", "))
}

// followTunnels makes answers leave through the tunnel over which the other
// side sends now.
func (n *nft) followTunnels() {
	for _, p := range n.waysBack() {
		if p.tunnel && !strings.Contains(p.family, "ipv6") {
			n.line(`    ct direction original iifname "%s" ct mark and %#x == %#x ct mark set ct mark and %#x or %#x`, p.iface, uint32(returnFlag), uint32(returnFlag), otherMarks, p.mark()|returnFlag)
		}
	}
}

const (
	movedChain = "route_moved" // picks another way for connections
	deadChain  = "route_dead"  // answers that a tunnel cannot carry now
)

func steerChain(route string) string { return "steer_" + route }

type ruleChain struct {
	name  string
	rules []string
}

// steering writes the chains that depend on measurements: one for each policy
// route that chooses between lines, and one for connections that have to move.
func (n *nft) steering(s Steering) []ruleChain {
	var out []ruleChain
	byKey := map[string]path{}
	for _, p := range n.paths {
		byKey[p.key()] = p
	}
	sites := model.OtherSites(n.c)
	networks := map[string][]netip.Prefix{}
	for _, w := range sites {
		networks[w.Site] = w.Networks
	}
	var uplinks []string
	for _, l := range model.SdwanLines(n.c) {
		if !slices.Contains(uplinks, l.Interface) {
			uplinks = append(uplinks, l.Interface)
		}
	}
	stale := map[uint32]bool{}
	for _, r := range model.List(n.c.PolicyRoutes) {
		if !model.Steered(r) {
			continue
		}
		all := len(model.List(r.Destinations)) > 0
		line := map[string]path{}
		for _, l := range model.LinesOf(n.c, r) {
			line[l.Name] = byKey[linePath(l, all, model.Bool(r.Strict)).key()]
		}
		ways := func(ws []Way, all bool) []string {
			var marks []uint32
			var weights []int
			for _, w := range ws {
				p := line[w.Line]
				if w.Tunnel != "" {
					p = byKey[tunnelPath(w.Tunnel, all).key()]
				}
				if p.id != 0 {
					marks, weights = append(marks, p.mark()), append(weights, w.Weight)
				}
			}
			return shared(marks, weights)
		}
		c := ruleChain{name: steerChain(r.Name)}
		choice := s.Routes[r.Name]
		// Where the lines of a strict policy route cannot carry something,
		// such as IPv6, no other line may either. The rest is not going to the
		// internet.
		strict := func(match string, ways []string) []string {
			if len(ways) == 0 && model.Bool(r.Strict) && len(uplinks) > 0 {
				return []string{fmt.Sprintf("%sfib daddr oifname %s drop", match, quoted(uplinks))}
			}
			for i := range ways {
				ways[i] = match + ways[i]
			}
			return ways
		}
		if model.Str(r.Site) != "" {
			c.rules = strict("", ways(choice.Everything, all))
		} else {
			// Networks with the same answer share a rule.
			type group struct {
				verdicts []string
				nets     [2][]string
			}
			var groups []*group
			for _, w := range sites {
				v := ways(choice.Sites[w.Site], true)
				if len(v) == 0 {
					v = []string{"return"} // to the site after all, not to the internet
					if model.Bool(r.Strict) {
						v = []string{"drop"}
					}
				}
				i := slices.IndexFunc(groups, func(g *group) bool { return slices.Equal(g.verdicts, v) })
				if i < 0 {
					i, groups = len(groups), append(groups, &group{verdicts: v})
				}
				for _, p := range networks[w.Site] {
					f := 0
					if p.Addr().Is6() {
						f = 1
					}
					groups[i].nets[f] = append(groups[i].nets[f], p.String())
				}
			}
			for f, ip := range []string{"ip", "ip6"} {
				for _, g := range groups {
					for _, v := range g.verdicts {
						if len(g.nets[f]) > 0 {
							c.rules = append(c.rules, fmt.Sprintf("%s daddr { %s } %s", ip, strings.Join(g.nets[f], ", "), v))
						}
					}
				}
			}
			c.rules = append(c.rules, strict("meta nfproto ipv4 ", ways(choice.Internet4, all))...)
			c.rules = append(c.rules, strict("meta nfproto ipv6 ", ways(choice.Internet6, all))...)
		}
		out = append(out, c)

		// Connections on a way that this policy route could use but does not,
		// to at least one place, have to be looked at again.
		used := func(ws []Way, name string) bool {
			return slices.ContainsFunc(ws, func(w Way) bool { return cmp.Or(w.Tunnel, w.Line) == name })
		}
		if model.Str(r.Site) == "" {
			for name, p := range line {
				ways := choice.Internet4
				if p.gw.Is6() {
					ways = choice.Internet6
				}
				if p.id != 0 && !used(ways, name) {
					stale[p.mark()] = true
				}
			}
			for _, w := range sites {
				for _, t := range append(slices.Clone(w.Direct), w.Through...) {
					if !used(choice.Sites[w.Site], t.Interface) {
						stale[byKey[tunnelPath(t.Interface, true).key()].mark()] = true
					}
				}
			}
		} else {
			for _, l := range model.Overlay(n.c) {
				if !used(choice.Everything, l.Name) {
					stale[byKey[tunnelPath(l.Name, all).key()].mark()] = true
				}
			}
		}
	}
	moved := ruleChain{name: movedChain}
	delete(stale, 0)
	if len(stale) > 0 {
		var marks []string
		for m := range stale {
			marks = append(marks, fmt.Sprintf("%#x", m))
		}
		slices.Sort(marks)
		// A connection whose sender address was replaced belongs to its line.
		moved.rules = append(moved.rules, fmt.Sprintf("ct direction original ct state established ct mark and %#x { %s } ct status and snat == 0 ct mark set ct mark and %#x jump route_new",
			uint32(wayMask), strings.Join(marks, ", "), otherMarks))
	}
	dead := ruleChain{name: deadChain}
	back := map[string]path{}
	for _, p := range n.waysBack() {
		back[p.iface] = p.path
	}
	for _, d := range s.Dead {
		p, ok := back[d.Tunnel]
		if !ok {
			continue
		}
		m := fmt.Sprintf("ct direction reply ct mark and %#x == %#x ", uint32(wayMask), p.mark()|returnFlag)
		if d.Site == "" {
			dead.rules = append(dead.rules, m+"accept")
			continue
		}
		for f, ip := range []string{"ip", "ip6"} {
			var nets []string
			for _, x := range networks[d.Site] {
				if x.Addr().Is6() == (f == 1) {
					nets = append(nets, x.String())
				}
			}
			if len(nets) > 0 {
				dead.rules = append(dead.rules, fmt.Sprintf("%sct original %s saddr { %s } accept", m, ip, strings.Join(nets, ", ")))
			}
		}
	}
	return append(out, dead, moved)
}

// shared divides connections over ways by their weight. The same connection
// always gets the same way.
func shared(marks []uint32, weights []int) []string {
	total, below := 0, 0
	for _, w := range weights {
		total += w
	}
	var out []string
	for i, m := range marks {
		below += weights[i]
		part := ""
		if below < total {
			part = fmt.Sprintf("symhash mod %d < %d ", total, below)
		}
		out = append(out, fmt.Sprintf("%sct mark set ct mark and %#x or %#x return", part, otherMarks, m))
	}
	return out
}

// SteerScript writes the commands that put s in force in the loaded rules.
func SteerScript(c model.Config, s Steering) string {
	c = model.WithOverlay(c)
	n := &nft{c: c, vrfOf: model.VrfOf(c), paths: paths(c)}
	if len(n.paths) == 0 {
		return ""
	}
	var b strings.Builder
	chains := n.steering(s)
	if model.Accelerates(c) {
		chains = append(chains, n.accelerated(s))
	}
	for _, ch := range chains {
		fmt.Fprintf(&b, "flush chain %s %s\n", Table, ch.name)
		for _, r := range ch.rules {
			fmt.Fprintf(&b, "add rule %s %s %s\n", Table, ch.name, r)
		}
	}
	return b.String()
}
