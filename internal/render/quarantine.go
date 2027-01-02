package render

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Devices in quarantine reach nothing through the firewall. They are known by
// hardware address, so a new address does not help them, and by IP address, so
// that others don't reach them either. The kernel takes each off by itself when
// its time is over.

// Sets with the devices in quarantine.
const (
	isolatedMACs = "quarantine_mac"
	isolatedIPv4 = "quarantine_ip4"
	isolatedIPv6 = "quarantine_ip6"

	blockedIPv4 = "blocked_ip4"
	blockedIPv6 = "blocked_ip6"
)

// QuarantineOpen are the ports where a device in quarantine may still manage the
// firewall, if its zone may. Whoever is cut off by mistake can undo it there.
func QuarantineOpen(c model.Config) []int { return []int{22, model.WebPort(c)} }

// Isolated is a device in quarantine and until when. MAC is empty for one
// behind another router.
type Isolated struct {
	MAC   string
	Addrs []netip.Addr
	Until time.Time
	// Blocked is a sender on the internet instead, and the rest is empty.
	Blocked netip.Prefix
}

func init() {
	objectUsers = append(objectUsers, func(c model.Config) []string {
		q, _ := model.Quarantine(c)
		return model.List(q.Allow)
	})
}

// isolatedElements lists what belongs in each set.
func isolatedElements(in []Isolated) map[string]string {
	left := map[string]map[string]int{isolatedMACs: {}, isolatedIPv4: {}, isolatedIPv6: {}, blockedIPv4: {}, blockedIPv6: {}}
	for _, d := range in {
		s := int(time.Until(d.Until).Seconds())
		if s <= 0 {
			continue
		}
		if d.Blocked.IsValid() {
			set := blockedIPv6
			if d.Blocked.Addr().Is4() {
				set = blockedIPv4
			}
			left[set][d.Blocked.Masked().String()] = max(s, left[set][d.Blocked.Masked().String()])
		}
		if d.MAC != "" {
			left[isolatedMACs][d.MAC] = max(s, left[isolatedMACs][d.MAC])
		}
		for _, a := range d.Addrs {
			set := isolatedIPv6
			if a.Is4() {
				set = isolatedIPv4
			}
			left[set][a.String()] = max(s, left[set][a.String()])
		}
	}
	out := map[string]string{}
	for set, es := range left {
		var l []string
		for _, e := range slices.Sorted(maps.Keys(es)) {
			l = append(l, fmt.Sprintf("%s timeout %ds", e, es[e]))
		}
		out[set] = strings.Join(l, ", ")
	}
	return out
}

// QuarantineUpdate writes the commands that replace the devices in quarantine
// and the blocked senders, in one step.
func QuarantineUpdate(c model.Config, in []Isolated) string {
	es := isolatedElements(in)
	var sets []string
	if _, on := model.Quarantine(c); on {
		sets = append(sets, isolatedMACs, isolatedIPv4, isolatedIPv6)
	}
	if _, on := model.BlockAttackers(c); on {
		sets = append(sets, blockedIPv4, blockedIPv6)
	}
	var b strings.Builder
	for _, set := range sets {
		fmt.Fprintf(&b, "flush set %s %s\n", Table, set)
		if es[set] != "" {
			fmt.Fprintf(&b, "add element %s %s { %s }\n", Table, set, es[set])
		}
	}
	return b.String()
}

// quarantineChains writes the chains that quarantineGate jumps to.
func (n *nft) quarantineChains(in []Isolated) {
	n.blockSenders(in)
	q, on := model.Quarantine(n.c)
	if !on {
		return
	}
	es := isolatedElements(in)
	for _, s := range [][2]string{{isolatedMACs, "ether_addr"}, {isolatedIPv4, "ipv4_addr"}, {isolatedIPv6, "ipv6_addr"}} {
		n.line("  set %s {", s[0])
		n.line("    type %s", s[1])
		n.line("    flags timeout")
		if es[s[0]] != "" {
			n.line("    elements = { %s }", es[s[0]])
		}
		n.line("  }")
	}
	n.line("  chain quarantine_forward {")
	for _, o := range model.List(q.Allow) {
		// Both ways, for the answers.
		n.line("    ip daddr @%s return", setName(true, o))
		n.line("    ip saddr @%s ct state established,related return", setName(true, o))
		n.line("    ip6 daddr @%s return", setName(false, o))
		n.line("    ip6 saddr @%s ct state established,related return", setName(false, o))
	}
	n.line("    drop")
	n.line("  }")
	n.line("  chain quarantine_input {")
	// It keeps its address, and the firewall stays its neighbour.
	n.line("    udp dport { 67, 547 } return")
	n.line("    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } return")
	n.line("    tcp dport { 22, %s } return", ports(webPorts(n.c)))
	n.line("    drop")
	n.line("  }")
}

// quarantineGate comes before everything that lets known connections pass.
func (n *nft) quarantineGate(hook string) {
	if _, on := model.Quarantine(n.c); !on {
		return
	}
	n.line("    ether saddr @%s jump quarantine_%s", isolatedMACs, hook)
	n.line("    ip saddr @%s jump quarantine_%s", isolatedIPv4, hook)
	n.line("    ip6 saddr @%s jump quarantine_%s", isolatedIPv6, hook)
	if hook == "forward" {
		n.line("    ip daddr @%s jump quarantine_forward", isolatedIPv4)
		n.line("    ip6 daddr @%s jump quarantine_forward", isolatedIPv6)
	}
}

// blockSenders drops everything from blocked senders before the kernel tracks
// connections, so a flood costs little.
func (n *nft) blockSenders(in []Isolated) {
	ports := model.BlockInterfaces(n.c)
	if _, on := model.BlockAttackers(n.c); !on {
		return
	}
	es := isolatedElements(in)
	for _, s := range [][2]string{{blockedIPv4, "ipv4_addr"}, {blockedIPv6, "ipv6_addr"}} {
		n.line("  set %s {", s[0])
		n.line("    type %s", s[1])
		n.line("    flags interval,timeout")
		if es[s[0]] != "" {
			n.line("    elements = { %s }", es[s[0]])
		}
		n.line("  }")
	}
	if len(ports) == 0 {
		return
	}
	n.line("  chain blocked {")
	n.line("    type filter hook prerouting priority raw - 5; policy accept;")
	n.line("    iifname %s ip saddr @%s drop", quoted(ports), blockedIPv4)
	n.line("    iifname %s ip6 saddr @%s drop", quoted(ports), blockedIPv6)
	n.line("  }")
}
