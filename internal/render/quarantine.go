package render

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Devices in quarantine reach nothing through the firewall. They are known by
// hardware address, so a new address does not help them, and by IP address, so
// that others don't reach them either. The kernel takes each off by itself when
// its time is over. Restricted devices have sets of their own and still reach the
// internet, where the policies decide as usual.

// Sets with the devices in quarantine.
const (
	isolatedMACs = "quarantine_mac"
	isolatedIPv4 = "quarantine_ip4"
	isolatedIPv6 = "quarantine_ip6"

	// Those that may still use the internet.
	restrictedMACs = "restricted_mac"
	restrictedIPv4 = "restricted_ip4"
	restrictedIPv6 = "restricted_ip6"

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
	// Internet means that it may still use the internet.
	Internet bool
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
	left := map[string]map[string]int{isolatedMACs: {}, isolatedIPv4: {}, isolatedIPv6: {}, restrictedMACs: {}, restrictedIPv4: {}, restrictedIPv6: {}, blockedIPv4: {}, blockedIPv6: {}}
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
		macs, four, six := isolatedMACs, isolatedIPv4, isolatedIPv6
		if d.Internet {
			macs, four, six = restrictedMACs, restrictedIPv4, restrictedIPv6
		}
		if d.MAC != "" {
			left[macs][d.MAC] = max(s, left[macs][d.MAC])
		}
		for _, a := range d.Addrs {
			set := six
			if a.Is4() {
				set = four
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
		sets = append(sets, isolatedMACs, isolatedIPv4, isolatedIPv6, restrictedMACs, restrictedIPv4, restrictedIPv6)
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
	for _, s := range [][2]string{{isolatedMACs, "ether_addr"}, {isolatedIPv4, "ipv4_addr"}, {isolatedIPv6, "ipv6_addr"},
		{restrictedMACs, "ether_addr"}, {restrictedIPv4, "ipv4_addr"}, {restrictedIPv6, "ipv6_addr"}} {
		n.line("  set %s {", s[0])
		n.line("    type %s", s[1])
		n.line("    flags timeout")
		if es[s[0]] != "" {
			n.line("    elements = { %s }", es[s[0]])
		}
		n.line("  }")
	}
	allowed := func() {
		for _, o := range model.List(q.Allow) {
			// Both ways, for the answers.
			n.line("    ip daddr @%s return", setName(true, o))
			n.line("    ip saddr @%s ct state established,related return", setName(true, o))
			n.line("    ip6 daddr @%s return", setName(false, o))
			n.line("    ip6 saddr @%s ct state established,related return", setName(false, o))
		}
	}
	n.line("  chain quarantine_forward {")
	allowed()
	n.line("    drop")
	n.line("  }")
	var uplinks []string
	for _, z := range n.c.Zones {
		if slices.Contains(model.UplinkZones(n.c), z.Name) {
			uplinks = append(uplinks, z.Interfaces...)
		}
	}
	n.line("  chain restricted_forward {")
	allowed()
	if len(uplinks) > 0 {
		n.line("    oifname %s return", quoted(uplinks))
		for _, m := range from(n.vrfOf, uplinks) {
			n.line("    %sreturn", m)
		}
	}
	n.line("    drop")
	n.line("  }")
	neighbour := func() {
		// It keeps its address, and the firewall stays its neighbour.
		n.line("    udp dport { 67, 547 } return")
		n.line("    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } return")
		n.line("    tcp dport { 22, %s } return", ports(webPorts(n.c)))
	}
	n.line("  chain quarantine_input {")
	neighbour()
	if model.ShowsNotice(n.c) {
		n.line("    ct status dnat meta l4proto { tcp, udp } th dport %d accept", model.NoticePort)
	}
	n.line("    drop")
	n.line("  }")
	n.line("  chain restricted_input {")
	neighbour()
	n.line("    meta l4proto { tcp, udp } th dport 53 return")
	n.line("    udp dport 123 return")
	if model.Decrypts(n.c) {
		// Connections to the internet that the proxy takes over. Those to others
		// inside do not get here, see restricted_decrypt.
		n.line("    meta mark and %#x == %#x return", decrypt.Mark, decrypt.Mark)
		n.line("    ct status dnat tcp dport %d-%d return", model.DecryptPortDetect, model.ScanPortsPlain[api.AntivirusModeBlock])
		n.line("    drop")
		n.line("  }")
		n.line("  chain restricted_decrypt {")
		if len(uplinks) > 0 {
			n.line("    fib daddr . mark oifname %s return", quoted(uplinks))
		}
		n.line("    accept")
		n.line("  }")
	} else {
		n.line("    drop")
		n.line("  }")
	}
	if model.ShowsNotice(n.c) {
		n.line("  chain quarantine_notice {")
		for _, o := range model.List(q.Allow) {
			n.line("    ip daddr @%s return", setName(true, o))
			n.line("    ip6 daddr @%s return", setName(false, o))
		}
		n.line("    udp dport 53 redirect to :%d", model.NoticePort)
		n.line("    tcp dport 80 redirect to :%d", model.NoticePort)
		n.line("  }")
	}
}

// fromDevices jumps to a chain for what devices in quarantine send.
func (n *nft) fromDevices(sets [3]string, chain string) {
	n.line("    ether saddr @%s jump %s", sets[0], chain)
	n.line("    ip saddr @%s jump %s", sets[1], chain)
	n.line("    ip6 saddr @%s jump %s", sets[2], chain)
}

var (
	isolatedSets   = [3]string{isolatedMACs, isolatedIPv4, isolatedIPv6}
	restrictedSets = [3]string{restrictedMACs, restrictedIPv4, restrictedIPv6}
)

// quarantineGate comes before everything that lets known connections pass.
func (n *nft) quarantineGate(hook string) {
	if _, on := model.Quarantine(n.c); !on {
		return
	}
	for i, sets := range [][3]string{isolatedSets, restrictedSets} {
		name := []string{"quarantine", "restricted"}[i]
		n.fromDevices(sets, name+"_"+hook)
		if hook == "forward" {
			n.line("    ip daddr @%s jump %s_forward", sets[1], name)
			n.line("    ip6 daddr @%s jump %s_forward", sets[2], name)
		}
	}
}

// quarantineNotice sends web pages without TLS and DNS queries of isolated
// devices to the page that says so.
func (n *nft) quarantineNotice() {
	if model.ShowsNotice(n.c) {
		n.fromDevices(isolatedSets, "quarantine_notice")
	}
}

// restrictedDecrypt keeps the decrypting proxy from being a way inside for
// devices that may only use the internet.
func (n *nft) restrictedDecrypt() {
	if _, on := model.Quarantine(n.c); on {
		n.fromDevices(restrictedSets, "restricted_decrypt")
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
