package render

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Policy routing uses the highest eight bits of the packet mark and of the
// connection mark. Seven of them number the way out. The eighth says that the
// connection came in through that way, so its answers have to go back there.
// Everything else on the firewall must leave these bits alone.
const (
	pathShift  = 24
	pathMask   = 0x7f000000
	returnFlag = 0x80000000
	wayMask    = pathMask | returnFlag
	otherMarks = 0x00ffffff
)

// Numbers of the routing tables and priorities of the lookup rules.
const (
	pathTable     = 20000
	pathDirect    = 500   // known networks first, where only the default route is replaced
	pathLookup    = 700   // then the table of the way out
	pathStrict    = 900   // the end for traffic that may not go another way
	pathInterface = 32770 // last, what is sent through the interface of a way out
)

// path is one way out that policy routes use.
type path struct {
	id     int // 1 to 126
	iface  string
	gw     netip.Addr // not valid for an interface that needs no gateway
	dhcp   bool       // the IPv4 gateway comes from the provider
	learns bool       // the IPv6 gateway comes from the provider
	all    bool       // also replaces more specific routes
	strict bool
	vrf    string
	tunnel bool // to another site of the SD-WAN
}

func (p path) key() string {
	return fmt.Sprintf("%s|%s|%v|%v", p.iface, p.gw, p.all, p.strict)
}

func (p path) mark() uint32 { return uint32(p.id) << pathShift }

// Way names the way out for people.
func (p path) way() string {
	if p.gw.IsValid() {
		return p.gw.String()
	}
	return p.iface
}

func pathOf(c model.Config, r api.PolicyRoute) path {
	iface, gw := model.WayOut(c, r)
	return path{iface: iface, gw: gw, all: model.Replaces(r), strict: model.Bool(r.Strict)}
}

// paths lists the ways out in use. The number of a path depends on where it
// leads and hardly on other paths, because connections keep the number.
func paths(c model.Config) []path {
	var found, out []path
	have := map[string]bool{}
	vrfOf := model.VrfOf(c)
	for _, r := range model.List(c.PolicyRoutes) {
		if model.Bool(r.Disabled) || model.Bool(r.Normal) || model.Steered(r) {
			continue
		}
		found = append(found, pathOf(c, r))
	}
	for _, p := range append(found, sdwanPaths(c)...) {
		if p.iface == "" || have[p.key()] {
			continue
		}
		have[p.key()] = true
		p.vrf = vrfOf[p.iface]
		for _, i := range c.Interfaces {
			if i.Name == p.iface && !model.DialsUp(i.Type) {
				p.dhcp = i.Mode == api.InterfaceModeDhcp
				p.learns = model.LearnsIPv6(i) && (p.dhcp || model.SetsIPv6(i))
			}
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b path) int { return strings.Compare(a.key(), b.key()) })
	const numbers = model.MaxPaths + 1
	used := map[int]bool{numbers: true} // see forward.Mark
	for i := range out[:min(len(out), model.MaxPaths)] {
		h := fnv.New32a()
		_, _ = h.Write([]byte(out[i].key()))
		id := int(h.Sum32()%numbers) + 1
		for used[id] {
			id = id%numbers + 1
		}
		used[id] = true
		out[i].id = id
	}
	return out
}

func policyRouteObjects(c model.Config) []string {
	var out []string
	for _, r := range model.List(c.PolicyRoutes) {
		out = append(out, append(model.List(r.Sources), model.List(r.Destinations)...)...)
	}
	return out
}

// PathTables names the routing tables of policy routes after their way out.
func PathTables(c model.Config) map[int]string {
	out := map[int]string{}
	for _, p := range paths(c) {
		out[pathTable+p.id] = p.way()
	}
	return out
}

// wayRoutes gives the routes and lookup rules of policy routes, in the format
// of systemd-networkd, for each interface that is a way out. They exist only
// while the interface does; without it traffic follows the routing table, or is
// dropped when the policy route is strict.
func wayRoutes(c model.Config) map[string]string {
	out := map[string]string{}
	dialled, mobile := map[string]bool{}, map[string]bool{}
	for _, i := range c.Interfaces {
		dialled[i.Name] = model.DialsUp(i.Type)
		mobile[i.Name] = i.Type == api.InterfaceTypeMobile
	}
	clustered := model.Clustered(c)
	for _, w := range paths(c) {
		var b, rules strings.Builder
		p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
		table := pathTable + w.id
		family := "both"
		if w.gw.Is4() {
			family = "ipv4"
		} else if w.gw.Is6() {
			family = "ipv6"
		}
		switch {
		case clustered && !w.dhcp && (w.gw.IsValid() || !w.learns) && !dialled[w.iface]:
			// The failover service places the others, see wayPlan.
		case w.gw.Is4():
			p("\n[Route]\nDestination=0.0.0.0/0\nGateway=%s\nTable=%d", w.gw, table)
		case w.gw.Is6():
			p("\n[Route]\nDestination=::/0\nGateway=%s\nTable=%d", w.gw, table)
		case w.dhcp || w.learns:
			if w.dhcp {
				p("\n[Route]\nGateway=_dhcp4\nTable=%d", table)
			}
			if w.learns {
				p("\n[Route]\nGateway=_ipv6ra\nTable=%d", table)
			}
		default:
			p("\n[Route]\nDestination=0.0.0.0/0\nScope=link\nTable=%d", table)
			if !mobile[w.iface] { // which carries IPv4 only
				p("\n[Route]\nDestination=::/0\nTable=%d", table)
			}
		}
		rule := func(priority int, more string) {
			fmt.Fprintf(&rules, "\n[RoutingPolicyRule]\nFamily=%s\nPriority=%d\n%s\n", family, priority, more)
		}
		// Known networks stay reachable directly, for answers always.
		base := 254
		if w.vrf != "" {
			base = model.VrfTable(w.vrf)
		}
		mark, mask := w.mark(), uint32(pathMask)
		if w.all {
			mark, mask = mark|returnFlag, wayMask
		}
		rule(pathDirect+w.id, fmt.Sprintf("FirewallMark=%#x/%#x\nTable=%d\nSuppressPrefixLength=0", mark, mask, base))
		rule(pathLookup+w.id, fmt.Sprintf("FirewallMark=%#x/%#x\nTable=%d", w.mark(), pathMask, table))
		// Lets the source check and the fast path find the way of answers.
		rule(pathInterface, fmt.Sprintf("OutgoingInterface=%s\nTable=%d", w.iface, table))
		out[w.iface] += b.String() + rules.String()
		if clustered && dialled[w.iface] {
			// The interface is only on one member, the rules must be on both.
			out[model.Str(model.Cluster(c).Link)] += rules.String()
		}
		if w.strict {
			// This rule must be there also while the way out is not, so all
			// ports have it.
			rule := fmt.Sprintf("\n[RoutingPolicyRule]\nFamily=%s\nPriority=%d\nFirewallMark=%#x/%#x\nType=blackhole\n", family, pathStrict, w.mark(), uint32(wayMask))
			for _, i := range c.Interfaces {
				if i.Type == api.InterfaceTypeEthernet || i.Name == w.iface {
					out[i.Name] += rule
				}
			}
		}
	}
	return out
}

// wayPlan gives the routes of policy routes that the failover service places.
func wayPlan(c model.Config) []ClusterRoute {
	var out []ClusterRoute
	provider, mobile := map[string]bool{}, map[string]bool{}
	for _, i := range c.Interfaces {
		provider[i.Name] = model.FromProvider(i)
		mobile[i.Name] = i.Type == api.InterfaceTypeMobile
	}
	for _, w := range paths(c) {
		r := ClusterRoute{Destination: "0.0.0.0/0", Interface: w.iface, Table: pathTable + w.id}
		switch {
		case w.gw.IsValid():
			r.Gateway = w.gw.String()
			if w.gw.Is6() {
				r.Destination = "::/0"
			}
			out = append(out, r)
		default:
			r.Across = provider[w.iface]
			out = append(out, r)
			if !mobile[w.iface] { // which carries IPv4 only
				r.Destination = "::/0"
				out = append(out, r)
			}
		}
	}
	return out
}

type wayBack struct {
	path
	family string // matches the packets it is for
}

// waysBack picks, for each interface and IP version, the way out over which
// answers leave when a connection came in there.
func (n *nft) waysBack() []wayBack {
	var out []wayBack
	have := map[string]bool{}
	for _, p := range n.paths {
		for _, v := range []string{"4", "6"} {
			if p.gw.IsValid() && p.gw.Is4() != (v == "4") || have[p.iface+v] {
				continue
			}
			have[p.iface+v] = true
			out = append(out, wayBack{p, "meta nfproto ipv" + v + " "})
		}
	}
	return out
}

func (n *nft) chain(c ruleChain) {
	n.line("  chain %s {", c.name)
	for _, r := range c.rules {
		n.line("    %s", r)
	}
	n.line("  }")
}

// tagSteering is the chain with the rules of SD-WAN for tags.
const tagSteering = "route_by_tag"

// steerByTag writes that chain, and reports whether there is one.
func (n *nft) steerByTag() bool {
	var rules []string
	for _, r := range model.List(n.c.PolicyRoutes) {
		if model.ByTag(r) {
			rules = append(rules, n.tagged(r.Tags)+"goto "+steerChain(r.Name))
		}
	}
	if len(rules) == 0 {
		return false
	}
	if not := model.NotSteered(n.c); len(not) > 0 {
		rules = append([]string{"iifname " + quoted(not) + " return"}, rules...)
	}
	n.chain(ruleChain{tagSteering, rules})
	return true
}

// entersBy matches where the traffic of r comes in. ok is false if it cannot.
func (n *nft) entersBy(r api.PolicyRoute, zones map[string]api.Zone) (match string, ok bool) {
	z, ok := zones[r.From]
	if model.SteeringOf(r) == "" {
		return "iifname " + quoted(z.Interfaces) + " ", ok
	}
	not := model.NotSteered(n.c)
	if r.From == "" {
		if len(not) == 0 {
			return "", true
		}
		return "iifname != " + quoted(not) + " ", true
	}
	z.Interfaces = slices.DeleteFunc(slices.Clone(z.Interfaces), func(i string) bool { return slices.Contains(not, i) })
	return "iifname " + quoted(z.Interfaces) + " ", ok && len(z.Interfaces) > 0
}

// policyRoutes writes the chains that choose the way out of new connections
// and put its number on every packet.
func (n *nft) policyRoutes(zones map[string]api.Zone) {
	if len(n.paths) == 0 {
		return
	}
	byKey := map[string]path{}
	for _, p := range n.paths {
		byKey[p.key()] = p
	}
	steering := n.steering(n.steer)
	last := len(steering) - 1 // it jumps to route_new
	for _, ch := range steering[:last] {
		n.chain(ch)
	}
	const only4, only6 = "meta nfproto ipv4 ", "meta nfproto ipv6 "
	byTag := n.steerByTag()
	n.line("  chain route_new {")
	for _, r := range model.List(n.c.PolicyRoutes) {
		in, ok := n.entersBy(r, zones)
		if model.Bool(r.Disabled) || !ok || model.ByTag(r) {
			continue
		}
		verdict := "return"
		if byTag && model.Passes(r) {
			verdict = "goto " + tagSteering
		}
		family := ""
		if model.Steered(r) {
			verdict = "goto " + steerChain(r.Name)
		} else if !model.Bool(r.Normal) {
			p, ok := byKey[pathOf(n.c, r).key()]
			if !ok {
				continue
			}
			verdict = fmt.Sprintf("ct mark set ct mark and %#x or %#x return", otherMarks, p.mark())
			if p.gw.Is4() {
				family = only4
			} else if p.gw.Is6() {
				family = only6
			}
		}
		to := ""
		if t := model.Str(r.To); t != "" {
			z, ok := zones[t]
			if !ok {
				continue
			}
			to = "fib daddr . mark oifname " + quoted(z.Interfaces) + " "
		}
		for _, m := range marked(r.Dscp, each(fromUsers(r.Name, r.Users, true), n.match(r.Sources, r.Destinations, r.Services, to+during(r.During)+n.tagged(r.Tags)+verdict))) {
			// A gateway takes only its own kind of packets.
			v4, v6 := otherFamily(m, false), otherFamily(m, true)
			if v4 && v6 {
				continue
			}
			if v4 && family == only6 || v6 && family == only4 {
				continue
			}
			f := family
			if v4 || v6 {
				f = ""
			}
			n.line("    %s%s%s", in, f, m)
		}
	}
	if byTag {
		n.line("    goto %s", tagSteering)
	}
	n.line("  }")
	n.chain(steering[last])
	restore := func(when string, directions ...string) {
		for _, p := range n.paths {
			for _, d := range directions {
				ct := p.mark()
				if d == "reply" {
					ct |= returnFlag
				}
				mark := ct
				if p.tunnel {
					// The flag looks at known networks first. For those of
					// another site that finds the preferred tunnel, not this.
					mark = p.mark()
				}
				n.line("    %sct direction %s ct mark and %#x == %#x meta mark set meta mark and %#x or %#x", when, d, uint32(wayMask), ct, otherMarks, mark)
			}
		}
	}
	n.line("  chain route_mark {")
	n.line("    type filter hook prerouting priority mangle; policy accept;")
	for _, p := range n.waysBack() {
		n.line(`    ct state new ct direction original iifname "%s" %sct mark set ct mark and %#x or %#x`, p.iface, p.family, otherMarks, p.mark()|returnFlag)
	}
	// What the other member of a cluster sends for an interface leaves there.
	for _, p := range n.waysBack() {
		if d := n.via[p.iface]; d != "" {
			n.line(`    ct state new ct direction original iifname "%s" %sct mark set ct mark and %#x or %#x`, d, p.family, otherMarks, p.mark())
		}
	}
	// Traffic for the firewall itself has arrived. In a VRF its addresses are
	// known only together with the interface.
	n.line("    ct state new ct direction original fib daddr type unicast fib daddr . iif type != local jump route_new")
	n.followTunnels()
	n.line("    jump %s", movedChain)
	n.line("    jump %s", deadChain)
	restore("", "original", "reply")
	n.line("  }")
	n.line("  chain route_output {")
	n.line("    type route hook output priority mangle; policy accept;")
	n.line("    jump %s", deadChain)
	// The packets of a tunnel between sites are marked already.
	restore(fmt.Sprintf("meta mark and %#x == 0 ", uint32(pathMask)), "reply")
	n.line("  }")
}
