package render

import (
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// A policy gives its connections a bandwidth. The connection remembers which one
// in its mark, so both directions of it are counted and held to the speed.
// These connections stay off the fast path, where nothing would count them.

// BandwidthCounter names the counters of a bandwidth: up, down and lost.
func BandwidthCounter(name, what string) string { return "bandwidth_" + name + "." + what }

const (
	// A sender may use what it saved up in this part of a second. With less, one
	// connection does not reach the speed.
	burstPerSecond = 4
	// The kernel hands over many packets as one. A smaller burst would drop
	// them always.
	minBurst = 256 << 10
)

func over(mbit int) string {
	rate := int64(mbit) * 125000
	return fmt.Sprintf("rate over %d bytes/second burst %d bytes", rate, max(rate/burstPerSecond, minBurst))
}

// bandwidthChain holds packets to the speed, as one side sees it.
func bandwidthChain(b model.BandwidthClass) string {
	if b.Receiver {
		return "bandwidth_" + b.Name + ".in"
	}
	return "bandwidth_" + b.Name
}

var bandwidthOf = fmt.Sprintf("ct mark and %#x ", model.BandwidthMask)

// noBandwidth matches connections that may use the fast path.
func (n *nft) noBandwidth() string {
	if len(model.UsedBandwidths(n.c)) == 0 {
		return ""
	}
	return bandwidthOf + "== 0 "
}

// setBandwidth gives a connection the bandwidth of p, unless an earlier policy
// chose one.
func (n *nft) setBandwidth(p api.Policy) {
	if m := model.PolicyBandwidth(n.c, p); m != 0 {
		n.line("    %s== 0 ct mark set ct mark or %#x", bandwidthOf, m)
	}
}

// useBandwidth writes the rule that holds a packet to the speed.
func (n *nft) useBandwidth() {
	var to []string
	for _, b := range model.UsedBandwidths(n.c) {
		to = append(to, fmt.Sprintf("%#x : jump %s", b.Mark, bandwidthChain(b)))
	}
	if len(to) > 0 {
		n.line("    %svmap { %s }", bandwidthOf, strings.Join(to, ", "))
	}
}

func (n *nft) bandwidths(zones map[string]api.Zone) {
	used := model.UsedBandwidths(n.c)
	if len(used) == 0 {
		return
	}
	written := map[string]bool{}
	for _, b := range used {
		each := b.Share != nil && *b.Share == api.BandwidthShareEach
		dirs := []struct {
			name, ct string
			mbit     *int
		}{{"up", "original", b.UploadMbit}, {"down", "reply", b.DownloadMbit}}
		account := "original"
		if b.Receiver {
			// After a translation, answers come from the real address.
			dirs[0].ct, dirs[1].ct, account = "reply", "original", "reply"
		}
		// Both sides share what follows.
		if !written[b.Name] {
			written[b.Name] = true
			for _, what := range []string{"up", "down", "lost"} {
				n.line("  counter %s { }", BandwidthCounter(b.Name, what))
			}
			for _, d := range dirs {
				if d.mbit == nil {
					continue
				}
				if each {
					n.line("  set bandwidth_%s.%s4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }", b.Name, d.name)
					n.line("  set bandwidth_%s.%s6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65535; }", b.Name, d.name)
				} else {
					n.line("  limit bandwidth_%s.%s { %s; }", b.Name, d.name, over(*d.mbit))
				}
			}
		}
		n.line("  chain %s {", bandwidthChain(b))
		lost := BandwidthCounter(b.Name, "lost")
		for _, d := range dirs {
			switch {
			case d.mbit == nil:
			case each:
				// One side of the connection has the account, for both directions.
				n.line("    ct direction %s update @bandwidth_%s.%s4 { ct %s ip saddr limit %s } counter name %s drop", d.ct, b.Name, d.name, account, over(*d.mbit), lost)
				n.line("    ct direction %s update @bandwidth_%s.%s6 { ct %s ip6 saddr limit %s } counter name %s drop", d.ct, b.Name, d.name, account, over(*d.mbit), lost)
			default:
				n.line(`    ct direction %s limit name "bandwidth_%s.%s" counter name %s drop`, d.ct, b.Name, d.name, lost)
			}
		}
		for _, d := range dirs {
			n.line("    ct direction %s counter name %s", d.ct, BandwidthCounter(b.Name, d.name))
		}
		n.line("  }")
	}

	if model.Decrypts(n.c) {
		// The proxy that decrypts answers for the server, so these connections
		// end on the firewall.
		ports := fmt.Sprintf("{ %d, %d, %d }", model.DecryptPortDetect, model.DecryptPortBlock, model.DecryptPortCheck)
		n.line("  chain bandwidth_in {")
		n.line("    type filter hook input priority filter - 1; policy accept;")
		n.line("    ct status and dnat == 0 accept")
		n.line("    tcp dport != %s accept", ports)
		n.useBandwidth()
		n.line("  }")
		n.line("  chain bandwidth_out {")
		n.line("    type filter hook output priority filter + 1; policy accept;")
		n.line("    ct status and dnat == 0 accept")
		n.line("    ct direction original accept")
		n.useBandwidth()
		n.line("  }")
	}

	// Traffic into a tunnel to another site needs its priority too, which goes on the
	// outside of its packets, see internal/sdwan/class.go.
	ifs := linkNames(n.c, func(model.OverlayLink) bool { return true })
	for _, s := range ActiveShaping(n.c) {
		ifs = append(ifs, s.Interface)
	}
	if ps := PrioritizedBandwidths(n.c); len(ps) > 0 && len(ifs) > 0 {
		n.line("  chain bandwidth_priority {")
		n.line("    type filter hook postrouting priority srcnat + 11; policy accept;")
		n.line("    oifname != %s accept", quoted(ifs))
		for _, p := range ps {
			n.line("    %s== %#x meta priority set %s", bandwidthOf, p.Mark, p.Class)
		}
		n.line("  }")
	}
	n.bandwidthAgain(zones)
}

// bandwidthAgain writes the chains that ask the policies for the bandwidth of
// connections that are open already, after a change or when the time of a policy
// starts or ends. kvguardd marks those connections.
func (n *nft) bandwidthAgain(zones map[string]api.Zone) {
	last := map[pair]int{}
	pairs := slices.DeleteFunc(n.pairs(zones, false), func(k pair) bool {
		last[k] = -1
		for i, p := range n.c.Policies {
			if k.about(p) && model.PolicyBandwidth(n.c, p) != 0 {
				last[k] = i
			}
		}
		return last[k] < 0
	})
	written := map[string]bool{}
	for _, k := range pairs {
		n.line("  chain b_from_%s_to_%s {", k.from, k.to)
		var here []api.Policy
		for _, p := range n.c.Policies[:last[k]+1] {
			// The app of an open connection is not known any more. kvguardd leaves those that such a policy decided about alone.
			if !k.about(p) || len(model.List(p.Apps)) > 0 || p.Action == api.PolicyActionContinue && model.PolicyBandwidth(n.c, p) == 0 {
				continue
			}
			here = append(here, p)
			n.line("    %sjump b_policy_%s", during(p.During), p.Name)
		}
		n.line("  }")
		for _, p := range here {
			if written[p.Name] {
				continue
			}
			written[p.Name] = true
			verdict := "accept" // only ends this look
			if model.PolicyBandwidth(n.c, p) != 0 {
				n.line("  chain b_matched_%s {", p.Name)
				n.setBandwidth(p)
				if p.Action != api.PolicyActionContinue {
					n.line("    accept")
				}
				n.line("  }")
				verdict = "goto b_matched_" + p.Name
			}
			n.line("  chain %s {", n.gate(p, "b_"))
			n.line("%s", "    "+strings.Join(marked(p.Dscp, n.match(p.Sources, p.Destinations, p.Services, n.tagged(p.Tags)+verdict)), "\n    "))
			n.line("  }")
		}
	}
	n.line("  chain bandwidth_again {")
	n.line("    type filter hook forward priority filter - 1; policy accept;")
	n.line("    ct direction reply accept")
	n.line("    %s!= %#x accept", bandwidthOf, model.BandwidthAgain)
	n.line("    ct mark set ct mark and %#x", ^uint32(model.BandwidthMask))
	for _, l := range n.between(zones, pairs, "b_") {
		n.line("    %s", l)
	}
	n.line("  }")
}

// BandwidthPriority says where connections with a mark go in a full line.
type BandwidthPriority struct {
	Mark  uint32
	Class string // of the shaper
}

// The shaper has four classes. Its numbers start with the lowest.
var priorityClasses = map[api.BandwidthPriority]string{api.BandwidthPriorityLow: "1:1", api.BandwidthPriorityNormal: "1:2", api.BandwidthPriorityHigh: "1:3", api.BandwidthPriorityHighest: "1:4"}

// PrioritizedBandwidths lists the bandwidths that the shaper has to know.
func PrioritizedBandwidths(c model.Config) []BandwidthPriority {
	var out []BandwidthPriority
	for _, b := range model.UsedBandwidths(c) {
		if b.Priority != nil && priorityClasses[*b.Priority] != "" {
			out = append(out, BandwidthPriority{b.Mark, priorityClasses[*b.Priority]})
		}
	}
	return out
}
