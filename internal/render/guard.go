package render

import (
	"fmt"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// A policy can limit each sender: new connections a minute, open connections,
// and different targets a minute, which is what a scan looks like. The kernel
// counts by itself, with the first packet of a connection, before anything else
// of the policy happens.
//
// Senders on the internet are counted by their /64 network with IPv6, because
// one attacker has all of it. Inside, each device counts for itself.
//
// When a list of the kernel is full, connections pass uncounted.

// GuardPrefix starts the report of a connection that went over a limit.
const GuardPrefix = "G"

const wholeNet = "ip6 saddr and ffff:ffff:ffff:ffff::"

// HeldSet names the set of senders that a policy blocks for a while.
func HeldSet(v4 bool, policy string) string {
	if v4 {
		return "held4_" + policy
	}
	return "held6_" + policy
}

// counts describes one way of counting.
type counts struct {
	v4       bool
	from     string // which senders
	sender   string
	set, typ string // names of sets, and the kind of address
}

func (n *nft) guardFamilies() []counts {
	out := []counts{{v4: true, sender: "ip saddr", set: "4_", typ: "ipv4_addr"}}
	var ports []string
	for _, z := range n.c.Zones {
		if slices.Contains(n.internet, z.Name) {
			ports = append(ports, z.Interfaces...)
		}
	}
	if len(ports) == 0 {
		return append(out, counts{sender: "ip6 saddr", set: "6_", typ: "ipv6_addr"})
	}
	return append(out,
		counts{from: "iifname " + quoted(ports) + " ", sender: wholeNet, set: "6_", typ: "ipv6_addr"},
		counts{from: "iifname != " + quoted(ports) + " ", sender: "ip6 saddr", set: "6_", typ: "ipv6_addr"})
}

// guards writes the sets and chains that count, and the one that stops blocked
// senders. Policies jump to guard_NAME.
func (n *nft) guards() {
	gs := model.Guards(n.c)
	if len(gs) == 0 {
		return
	}
	n.internet = model.UplinkZones(n.c)
	families := n.guardFamilies()
	for _, g := range gs {
		for _, x := range []struct{ v, typ string }{{"4_", "ipv4_addr"}, {"6_", "ipv6_addr"}} {
			// The time is that in which a limit is whole again, and more.
			counting := "flags dynamic,timeout; timeout 2m; size 65535;"
			if g.Guard.NewPerMinute != nil {
				n.line("  set rate%s%s { type %s; %s }", x.v, g.Name, x.typ, counting)
			}
			if g.Guard.Open != nil {
				n.line("  set open%s%s { type %s; flags dynamic; size 65535; }", x.v, g.Name, x.typ)
			}
			if g.Guard.Scans != nil {
				n.line("  set seen%s%s { type %s . %s . inet_proto . inet_service; flags dynamic,timeout; timeout 1m; size 65535; }", x.v, g.Name, x.typ, x.typ)
				n.line("  set scan%s%s { type %s; %s }", x.v, g.Name, x.typ, counting)
			}
			if g.Blocks() {
				n.line("  set held%s%s { type %s; flags dynamic,timeout; timeout %ds; size 65535; }", x.v, g.Name, x.typ, int(g.Time().Seconds()))
			}
		}
		over := func(limit api.EventLimit) string {
			name := fmt.Sprintf("over_%s_%s", limit, g.Name)
			n.line("  chain %s {", name)
			if g.Blocks() {
				for _, f := range families {
					n.line("    %sadd @held%s%s { %s }", f.from, f.set, g.Name, f.sender)
				}
			}
			n.line(`    limit rate 5/second burst 20 packets log prefix "%s %s %s" group %d snaplen 128`, GuardPrefix, g.Name, limit, LogGroup)
			n.line("    drop")
			n.line("  }")
			return "goto " + name
		}
		var rules []string
		if k := g.Guard.NewPerMinute; k != nil {
			to := over(api.EventLimitNew)
			for _, f := range families {
				rules = append(rules, fmt.Sprintf("%supdate @rate%s%s { %s limit rate over %d/minute burst %d packets } %s", f.from, f.set, g.Name, f.sender, *k, *k, to))
			}
		}
		if k := g.Guard.Scans; k != nil {
			to := over(api.EventLimitScan)
			for _, f := range families {
				daddr := "ip6 daddr"
				if f.v4 {
					daddr = "ip daddr"
				}
				target := fmt.Sprintf("%s . %s . meta l4proto . th dport", daddr[:len(daddr)-5]+"saddr", daddr)
				seen := "seen" + f.set + g.Name
				rules = append(rules, fmt.Sprintf("%smeta l4proto { tcp, udp } %s != @%s add @%s { %s } update @scan%s%s { %s limit rate over %d/minute burst %d packets } %s",
					f.from, target, seen, seen, target, f.set, g.Name, f.sender, *k, *k, to))
			}
		}
		if k := g.Guard.Open; k != nil {
			to := over(api.EventLimitOpen)
			for _, f := range families {
				rules = append(rules, fmt.Sprintf("%sadd @open%s%s { %s ct count over %d } %s", f.from, f.set, g.Name, f.sender, *k, to))
			}
		}
		n.line("  chain guard_%s {", g.Name)
		n.line("    ct status confirmed return")
		for _, r := range rules {
			n.line("    %s", r)
		}
		n.line("  }")
	}
	n.held(gs)
}

// held stops new connections of senders that a policy blocks, whatever they are
// for. Those that others open to them go on, so nobody can cut us off from a
// server by sending packets in its name.
func (n *nft) held(gs []model.Guarded) {
	if !slices.ContainsFunc(gs, model.Guarded.Blocks) {
		return
	}
	n.line("  chain held {")
	n.line("    type filter hook prerouting priority mangle - 5; policy accept;")
	n.line("    ct state != new accept")
	n.line("    ct status confirmed accept")
	// A device keeps its address, and a mistake can be undone.
	n.line("    udp dport { 67, 547 } accept")
	for _, z := range n.c.Zones {
		for _, p := range QuarantineOpen(n.c) {
			if len(z.Interfaces) > 0 && model.Manages(n.c, z, p) {
				n.line("    iifname %s tcp dport %d fib daddr type local accept", quoted(z.Interfaces), p)
			}
		}
	}
	for _, g := range gs {
		if !g.Blocks() {
			continue
		}
		in := ""
		if len(g.From) > 0 {
			var ports []string
			for _, z := range n.c.Zones {
				if slices.Contains(g.From, z.Name) {
					ports = append(ports, z.Interfaces...)
				}
			}
			if len(ports) == 0 {
				continue
			}
			in = "iifname " + quoted(ports) + " "
		}
		n.line("    %sip saddr @%s drop", in, HeldSet(true, g.Name))
		n.line("    %sip6 saddr @%s drop", in, HeldSet(false, g.Name))
		n.line("    %s%s @%s drop", in, wholeNet, HeldSet(false, g.Name))
	}
	n.line("  }")
}

// guarded lets the limits of p come before verdict. Where a connection could
// come by twice, only one of the places may use it.
func (n *nft) guarded(p api.Policy, prefix, verdict string) string {
	if p.Guard == nil {
		return verdict
	}
	n.line("  chain %sguarded_%s {", prefix, p.Name)
	n.line("    jump guard_%s", p.Name)
	n.line("    %s", verdict)
	n.line("  }")
	return "goto " + prefix + "guarded_" + p.Name
}
