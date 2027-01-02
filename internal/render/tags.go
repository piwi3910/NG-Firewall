package render

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// Tags are numbers in the lowest bits of the connection mark. Tagging rules set
// them on new connections before those are translated and routed, and policies
// can replace them. A tag belongs to a connection, so it counts for both
// directions, and in a cluster on both members.

func init() {
	objectUsers = append(objectUsers, func(c model.Config) []string {
		var out []string
		for _, r := range model.ActiveTagRules(c) {
			out = append(out, append(model.List(r.Sources), model.List(r.Destinations)...)...)
		}
		return out
	})
}

func macSet(object string) string { return "am_" + object }

// macSets writes the hardware addresses behind the objects in use.
func (n *nft) macSets() {
	for _, a := range n.c.Addresses {
		if !n.used[a.Name] {
			continue
		}
		macs := n.contents.MACs(n.c, a.Name)
		if objects.HardwareChanges(n.c, a.Name) {
			n.macs[a.Name] = true
			n.line("  set %s {", macSet(a.Name))
			n.line("    type ether_addr")
			if len(macs) > 0 {
				n.line("    elements = { %s }", strings.Join(macs, ", "))
			}
			n.line("  }")
		} else if len(macs) > 0 {
			n.macs[a.Name] = true
			n.line("  set %s { type ether_addr; elements = { %s }; }", macSet(a.Name), strings.Join(macs, ", "))
		}
	}
}

// tagged matches connections with one of these tags. No tags match everything.
func (n *nft) tagged(names *[]string) string { return tagMatch(n.c, names) }

func tagMatch(c model.Config, names *[]string) string {
	if len(model.List(names)) == 0 {
		return ""
	}
	var numbers []string
	for _, name := range *names {
		if t, ok := model.Tag(c, name); ok {
			numbers = append(numbers, strconv.Itoa(t.Number))
		}
	}
	if len(numbers) == 0 {
		numbers = []string{strconv.Itoa(model.TagMask + 1)} // can never be
	}
	return fmt.Sprintf("ct mark and %#x { %s } ", model.TagMask, strings.Join(numbers, ", "))
}

// setTag puts a tag on the connection.
func setTag(c model.Config, name *string) string {
	t, ok := model.Tag(c, model.Str(name))
	if !ok {
		return ""
	}
	return fmt.Sprintf("ct mark set ct mark and %#x or %#x ", ^uint32(model.TagMask), t.Number)
}

// notPrioritized keeps connections out of the flow table whose packets have to
// be changed, because the flow table does not do that.
func notPrioritized(c model.Config) string {
	out := ""
	for _, t := range prioritized(c) {
		out += fmt.Sprintf("ct mark and %#x != %#x ", model.TagMask, t.Number)
	}
	return out
}

func prioritized(c model.Config) []api.Tag {
	var out []api.Tag
	for _, t := range model.List(c.Tags) {
		if t.Dscp != nil && *t.Dscp != "" {
			out = append(out, t)
		}
	}
	return out
}

// tagging writes the chain of the tagging rules, and the one that writes the
// priority of a tag into packets.
func (n *nft) tagging(zones map[string]api.Zone) {
	if rules := model.ActiveTagRules(n.c); len(rules) > 0 {
		n.line("  chain tag_new {")
		for _, r := range rules {
			in := ""
			if f := model.Str(r.From); f != "" {
				z, ok := zones[f]
				if !ok {
					continue // a zone without interfaces sends nothing
				}
				in = "iifname " + quoted(z.Interfaces) + " "
			}
			verdict := setTag(n.c, &r.Tag) + "return"
			for _, m := range marked(r.Dscp, n.match(r.Sources, r.Destinations, r.Services, verdict)) {
				n.line("    %s%s", in, m)
			}
		}
		n.line("  }")
		n.line("  chain tag_connections {")
		// Before the way out is chosen, which can depend on the tag.
		n.line("    type filter hook prerouting priority mangle - 5; policy accept;")
		guard := ""
		if vs := vrfNames(n.c); len(vs) > 0 {
			// The kernel shows a packet a second time, as if it came from the VRF.
			guard = "iifname != " + quoted(vs) + " "
		}
		n.line("    %sct state new ct direction original jump tag_new", guard)
		n.line("  }")
	}
	if model.Decrypts(n.c) && len(model.List(n.c.Tags)) > 0 {
		// The proxy that decrypts gives its own connection the tag of the one
		// from the client.
		n.line("  chain tag_own {")
		n.line("    type filter hook output priority mangle - 5; policy accept;")
		n.line("    ct state new ct direction original meta mark and %#x != 0 ct mark set meta mark and %#x", model.TagMask, model.TagMask)
		n.line("  }")
	}
	if ts := prioritized(n.c); len(ts) > 0 {
		n.line("  chain tag_priority {")
		// After source NAT, which can depend on the priority that came in.
		n.line("    type filter hook postrouting priority srcnat + 10; policy accept;")
		if model.Accelerates(n.c) {
			n.line("    %saccept", lineSide) // the other firewall knows these by their priority
		}
		for _, t := range ts {
			for _, ip := range []string{"ip", "ip6"} {
				n.line("    ct mark and %#x == %#x %s dscp set %s", model.TagMask, t.Number, ip, *t.Dscp)
			}
		}
		n.line("  }")
	}
}

// marked puts the match for priorities before every rule.
func marked(l *[]api.Dscp, rules []string) []string {
	var out []string
	for _, r := range rules {
		for _, d := range dscpMatches(l, r) {
			out = append(out, d+r)
		}
	}
	return out
}

// dscpMatches writes the matches of priorities for a rule that starts with m.
func dscpMatches(l *[]api.Dscp, m string) []string {
	if len(model.List(l)) == 0 {
		return []string{""}
	}
	set := "{ " + strings.Join(words(l), ", ") + " } "
	switch {
	case strings.HasPrefix(m, "ip "):
		return []string{"ip dscp " + set}
	case strings.HasPrefix(m, "ip6 "):
		return []string{"ip6 dscp " + set}
	}
	return []string{"ip dscp " + set, "ip6 dscp " + set}
}
