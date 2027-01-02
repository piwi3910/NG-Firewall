package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// NeverThreats are the networks that threat blocking leaves alone whatever a
// list says. Some lists have all addresses that don't belong on the internet,
// which would cut off a firewall behind another router.
var NeverThreats = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// ThreatPrefix starts the log lines of threat blocking. The words after it are
// the list, and in or out.
const ThreatPrefix = "T"

// ThreatPassed follows in or out when the traffic was let through.
const ThreatPassed = "-pass"

// ThreatCounter is the counter of packets from (in) or to (out) list.
func ThreatCounter(way, list string) string { return "threat_" + way + "_" + list }

func threatObjects(c model.Config) []string {
	t, _ := model.Threats(c)
	return slices.Concat(model.List(t.Lists), model.List(t.Exceptions), model.ThreatObjects(c))
}

// ThreatList is a list and what happens to its traffic.
type ThreatList struct {
	Name   string // as counters and the log call it
	Object string
	Except string // the object with what this list does not block, if there is one
	Action api.ThreatRuleAction
	// In and Out are the interfaces where its traffic comes in, from and to listed
	// addresses. Without a limit Everywhere is set instead of Out.
	In, Out    []string
	Everywhere bool
	// Opened says that only who opened a connection counts, or a limit to one way
	// or zone would also stop the answers to what goes the other way.
	Opened bool
}

// ThreatLists lists them in the order of the rules. What the user blocks comes first,
// then the lists that block everywhere, because they need no connection to decide.
func ThreatLists(c model.Config) []ThreatList {
	t, on := model.Threats(c)
	if !on {
		return nil
	}
	from, hidden := model.ThreatInterfaces(c), model.ThreatObjects(c)
	var out []ThreatList
	if slices.Contains(hidden, model.ThreatBlocked) {
		out = append(out, ThreatList{Name: model.ThreatOverrides, Object: model.ThreatBlocked, Action: api.ThreatRuleActionBlock, In: from, Everywhere: true})
	}
	for _, l := range model.List(t.Lists) {
		r := model.ThreatRule(c, l)
		x := ThreatList{Name: l, Object: l, Action: *r.Action, In: from, Everywhere: true}
		if n := model.ThreatAllowedFrom(l); slices.Contains(hidden, n) {
			x.Except = n
		}
		if zones := model.List(r.Zones); len(zones) > 0 {
			x.In, x.Everywhere = nil, false
			for _, z := range c.Zones {
				if !slices.Contains(zones, z.Name) {
					continue
				}
				for _, i := range z.Interfaces {
					if slices.Contains(from, i) {
						x.In = append(x.In, i)
					} else {
						x.Out = append(x.Out, i)
					}
				}
			}
		}
		if *r.Direction == api.ThreatRuleDirectionIn {
			x.Out, x.Everywhere = nil, false
		}
		if *r.Direction == api.ThreatRuleDirectionOut {
			x.In = nil
		}
		x.Opened = x.Action != api.ThreatRuleActionBlock || !x.Everywhere || len(x.In) < len(from)
		out = append(out, x)
	}
	slices.SortStableFunc(out, func(a, b ThreatList) int {
		switch {
		case a.Opened == b.Opened:
			return 0
		case a.Opened:
			return 1
		}
		return -1
	})
	return out
}

// Ranges is what the list has, without what the user allowed for it.
func (l ThreatList) Ranges(contents objects.Contents) []ipset.Range {
	if l.Except == "" {
		return contents[l.Object]
	}
	return ipset.Subtract(contents[l.Object], contents[l.Except])
}

// Early reports whether the driver of a network card can drop its senders. It knows
// neither zones nor connections.
func (l ThreatList) Early() bool { return !l.Opened }

// ThreatExceptions lists the objects that no list blocks.
func ThreatExceptions(c model.Config) []string {
	t, _ := model.Threats(c)
	out := slices.Clone(model.List(t.Exceptions))
	if slices.Contains(model.ThreatObjects(c), model.ThreatAllowed) {
		out = append([]string{model.ThreatAllowed}, out...)
	}
	return out
}

func never(v4 bool) string {
	var out []string
	for _, p := range NeverThreats {
		if p.Addr().Is4() == v4 {
			out = append(out, p.String())
		}
	}
	return "{ " + strings.Join(out, ", ") + " }"
}

// threats drops traffic from and to dangerous addresses. It runs before the
// kernel tracks connections, so a flood costs little. A sender is judged where
// the internet comes in, a destination everywhere else.
func (n *nft) threats() {
	if _, on := model.Threats(n.c); !on {
		return
	}
	lists := ThreatLists(n.c)
	for _, l := range lists {
		n.line("  counter %s { }", ThreatCounter("in", l.Name))
		n.line("  counter %s { }", ThreatCounter("out", l.Name))
	}
	// What was logged in the last minute: what is stopped, and what only goes to the log.
	for _, set := range []string{"seen", "noted"} {
		n.line("  set threat_%s_in4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }", set)
		n.line("  set threat_%s_in6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65535; }", set)
		n.line("  set threat_%s_out4 { type ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }", set)
		n.line("  set threat_%s_out6 { type ipv6_addr . ipv6_addr; flags dynamic,timeout; timeout 1m; size 65535; }", set)
	}
	for _, l := range lists {
		for _, way := range []string{"in", "out"} {
			memory, verdict, word := "seen", "drop", way
			if l.Action != api.ThreatRuleActionBlock {
				memory, verdict, word = "noted", "return", way+ThreatPassed
			}
			n.line("  chain %s {", ThreatCounter(way, l.Name))
			n.line("    counter name %s", ThreatCounter(way, l.Name))
			for _, f := range []struct{ version, ip string }{{"4", "ip"}, {"6", "ip6"}} {
				key := f.ip + " saddr"
				if way == "out" {
					key += " . " + f.ip + " daddr"
				}
				set := "@threat_" + memory + "_" + way + f.version
				n.line("    %s %s %s", key, set, verdict)
				n.line(`    add %s { %s } limit rate 50/second burst 100 packets log prefix "%s %s %s" group %d snaplen 128`, set, key, ThreatPrefix, l.Name, word, LogGroup)
			}
			n.line("    %s", verdict)
			n.line("  }")
		}
	}
	judge := func(lists []ThreatList, from []string, field, way string) {
		match := ""
		if len(from) > 0 {
			match = "iifname " + quoted(from) + " "
		}
		n.line("    %sip %s %s accept", match, field, never(true))
		n.line("    %sip6 %s %s accept", match, field, never(false))
		for _, o := range ThreatExceptions(n.c) {
			n.line("    %sip %s @%s accept", match, field, setName(true, o))
			n.line("    %sip6 %s @%s accept", match, field, setName(false, o))
		}
		for _, l := range lists {
			match, verb := match, "goto"
			if l.Action != api.ThreatRuleActionBlock {
				verb = "jump" // another list can still block it
			}
			if way == "in" {
				if len(l.In) == 0 {
					continue
				}
				match = "iifname " + quoted(l.In) + " "
			} else if !l.Everywhere {
				if len(l.Out) == 0 {
					continue
				}
				match = "iifname " + quoted(l.Out) + " "
			}
			for _, v4 := range []bool{true, false} {
				ip, except := "ip", ""
				if !v4 {
					ip = "ip6"
				}
				if l.Except != "" {
					except = fmt.Sprintf("%s %s != @%s ", ip, field, setName(v4, l.Except))
				}
				n.line("    %s%s %s @%s %s%s %s", match, ip, field, setName(v4, l.Object), except, verb, ThreatCounter(way, l.Name))
			}
		}
	}
	chain := func(name, priority string, lists []ThreatList, more ...string) {
		if len(lists) == 0 {
			return
		}
		n.line("  chain %s {", name)
		n.line("    type filter hook prerouting priority %s; policy accept;", priority)
		// The kernel shows a packet a second time, as if it came from the VRF.
		n.line("    iifname %s accept", quoted(append([]string{"lo"}, vrfNames(n.c)...)))
		for _, l := range more {
			n.line("    %s", l)
		}
		if in := model.ThreatInterfaces(n.c); len(in) > 0 {
			judge(lists, in, "saddr", "in")
			n.line("    iifname %s accept", quoted(in))
		}
		judge(lists, nil, "daddr", "out")
		n.line("  }")
	}
	split := slices.IndexFunc(lists, func(l ThreatList) bool { return l.Opened })
	if split < 0 {
		split = len(lists)
	}
	chain("threats", "-310", lists[:split])
	// This one needs the connection, which the kernel knows from -200 on, and comes
	// before addresses are translated.
	chain("threats_opened", "mangle - 20", lists[split:], "ct direction reply accept")
}

// Threat is why threat blocking stops traffic.
type Threat struct {
	List   string
	Listed api.EventListed
}

// ThreatRanges returns what is never blocked, merged.
func ThreatRanges(c model.Config, contents objects.Contents) []ipset.Range {
	var out []ipset.Range
	for _, p := range NeverThreats {
		out = append(out, ipset.FromPrefix(p))
	}
	for _, o := range ThreatExceptions(c) {
		out = append(out, contents[o]...)
	}
	return ipset.Merge(out)
}

// FindThreat follows the same order as the rules above for a packet that comes
// in through an interface. Lists that only write to the log stop nothing.
func FindThreat(c model.Config, contents objects.Contents, in string, src, dst netip.Addr) (Threat, bool) {
	a, listed, outside := dst, api.EventListedDestination, slices.Contains(model.ThreatInterfaces(c), in)
	if outside {
		a, listed = src, api.EventListedSource
	}
	lists := ThreatLists(c)
	if len(lists) == 0 || ipset.Contains(ThreatRanges(c, contents), a) {
		return Threat{}, false
	}
	for _, l := range lists {
		here := l.Everywhere || slices.Contains(l.Out, in)
		if outside {
			here = slices.Contains(l.In, in)
		}
		if here && l.Action == api.ThreatRuleActionBlock && ipset.Contains(l.Ranges(contents), a) {
			return Threat{l.Name, listed}, true
		}
	}
	return Threat{}, false
}

// EarlyPorts lists the physical ports where the driver of the network card can
// drop listed senders. It sees neither VLANs nor zones, so all that such a port
// carries must be in the zones where the internet comes in.
func EarlyPorts(c model.Config) []string {
	t, on := model.Threats(c)
	if !on || t.EarlyDrop != nil && *t.EarlyDrop == api.ThreatBlockingEarlyDropOff {
		return nil
	}
	inside := map[string]bool{} // ports that carry something else
	outside := map[string]bool{}
	from := model.ThreatInterfaces(c)
	port := func(name string) string {
		for range c.Interfaces {
			i, ok := model.FindInterface(c, name)
			if !ok {
				return ""
			}
			if i.Type == api.InterfaceTypeEthernet {
				return i.Name
			}
			name = model.Str(i.Parent)
		}
		return ""
	}
	for _, i := range c.Interfaces {
		// Members of a bridge or bond, and VRFs, stay with the rules.
		for _, m := range model.List(i.Members) {
			inside[port(m)] = true
		}
	}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			if slices.Contains(from, i) {
				outside[port(i)] = true
			} else {
				inside[port(i)] = true
			}
		}
	}
	var out []string
	for _, i := range c.Interfaces {
		if outside[i.Name] && !inside[i.Name] && i.Type == api.InterfaceTypeEthernet && (i.Xdp == nil || *i.Xdp != api.InterfaceXdpOff) {
			out = append(out, i.Name)
		}
	}
	return out
}
