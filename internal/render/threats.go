package render

import (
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

// ThreatCounter is the counter of packets from (in) or to (out) list.
func ThreatCounter(way, list string) string { return "threat_" + way + "_" + list }

func threatObjects(c model.Config) []string {
	t, _ := model.Threats(c)
	return slices.Concat(model.List(t.Lists), model.List(t.Exceptions))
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
	t, on := model.Threats(n.c)
	if !on {
		return
	}
	lists := model.List(t.Lists)
	for _, l := range lists {
		n.line("  counter %s { }", ThreatCounter("in", l))
		n.line("  counter %s { }", ThreatCounter("out", l))
	}
	// What was logged in the last minute.
	n.line("  set threat_seen_in4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }")
	n.line("  set threat_seen_in6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65535; }")
	n.line("  set threat_seen_out4 { type ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }")
	n.line("  set threat_seen_out6 { type ipv6_addr . ipv6_addr; flags dynamic,timeout; timeout 1m; size 65535; }")
	for _, l := range lists {
		for _, way := range []string{"in", "out"} {
			n.line("  chain %s {", ThreatCounter(way, l))
			n.line("    counter name %s", ThreatCounter(way, l))
			for _, f := range []struct{ version, ip string }{{"4", "ip"}, {"6", "ip6"}} {
				key := f.ip + " saddr"
				if way == "out" {
					key += " . " + f.ip + " daddr"
				}
				set := "@threat_seen_" + way + f.version
				n.line("    %s %s drop", key, set)
				n.line(`    add %s { %s } limit rate 50/second burst 100 packets log prefix "%s %s %s" group %d snaplen 128`, set, key, ThreatPrefix, l, way, LogGroup)
			}
			n.line("    drop")
			n.line("  }")
		}
	}
	judge := func(match, field, way string) {
		n.line("    %sip %s %s accept", match, field, never(true))
		n.line("    %sip6 %s %s accept", match, field, never(false))
		for _, o := range model.List(t.Exceptions) {
			n.line("    %sip %s @%s accept", match, field, setName(true, o))
			n.line("    %sip6 %s @%s accept", match, field, setName(false, o))
		}
		for _, l := range lists {
			n.line("    %sip %s @%s goto %s", match, field, setName(true, l), ThreatCounter(way, l))
			n.line("    %sip6 %s @%s goto %s", match, field, setName(false, l), ThreatCounter(way, l))
		}
	}
	n.line("  chain threats {")
	n.line("    type filter hook prerouting priority -310; policy accept;")
	// The kernel shows a packet a second time, as if it came from the VRF.
	n.line("    iifname %s accept", quoted(append([]string{"lo"}, vrfNames(n.c)...)))
	if in := model.ThreatInterfaces(n.c); len(in) > 0 {
		judge("iifname "+quoted(in)+" ", "saddr", "in")
		n.line("    iifname %s accept", quoted(in))
	}
	judge("", "daddr", "out")
	n.line("  }")
}

// Threat is why threat blocking stops traffic.
type Threat struct {
	List   string
	Listed api.EventListed
}

// ThreatRanges returns what is never blocked, merged.
func ThreatRanges(c model.Config, contents objects.Contents) []ipset.Range {
	t, _ := model.Threats(c)
	var out []ipset.Range
	for _, p := range NeverThreats {
		out = append(out, ipset.FromPrefix(p))
	}
	for _, o := range model.List(t.Exceptions) {
		out = append(out, contents[o]...)
	}
	return ipset.Merge(out)
}

// FindThreat follows the same order as the rules above for a packet that comes
// in through an interface.
func FindThreat(c model.Config, contents objects.Contents, in string, src, dst netip.Addr) (Threat, bool) {
	t, on := model.Threats(c)
	if !on {
		return Threat{}, false
	}
	a, listed := dst, api.EventListedDestination
	if slices.Contains(model.ThreatInterfaces(c), in) {
		a, listed = src, api.EventListedSource
	}
	if ipset.Contains(ThreatRanges(c, contents), a) {
		return Threat{}, false
	}
	for _, l := range model.List(t.Lists) {
		if ipset.Contains(contents[l], a) {
			return Threat{l, listed}, true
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
