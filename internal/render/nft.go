// Package render turns a configuration into the files and rules that the
// Linux networking stack and the services on the firewall understand.
package render

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// Table is the nftables table that holds all our rules.
const Table = "inet kvguard"

type nft struct {
	written map[string]bool // policies that have their chain
	strings.Builder
	c        model.Config
	contents objects.Contents
	used     map[string]bool // objects that need sets
	macs     map[string]bool // objects with hardware addresses
	dnsPorts []int           // where questions about names may have been sent
	apps     *apps.Catalog   // see catalog
	vrfOf    map[string]string
	paths    []path
	// via has the VLAN to the other member of a cluster, for each interface.
	via   map[string]string
	steer Steering
	// internet has the zones that lead there. Only guards uses it.
	internet []string
}

func (n *nft) line(format string, args ...any) {
	fmt.Fprintf(n, format+"\n", args...)
}

func setName(v4 bool, object string) string {
	if v4 {
		return "a4_" + object
	}
	return "a6_" + object
}

// learnTimeout is how long the kernel keeps a source for us to collect.
const learnTimeout = "10s"

// LearnSet is the kernel's list of the latest sources that matched a policy.
func LearnSet(v4 bool, policy string) string {
	if v4 {
		return "new4_" + policy
	}
	return "new6_" + policy
}

// LearningPolicies returns the policies that add sources to an object.
func LearningPolicies(c model.Config) []api.Policy {
	var out []api.Policy
	for _, p := range c.Policies {
		if !model.Bool(p.Disabled) && model.Str(p.AddSourceTo) != "" {
			out = append(out, p)
		}
	}
	return out
}

func quoted(names []string) string {
	q := make([]string, len(names))
	for i, s := range names {
		q[i] = `"` + s + `"`
	}
	return "{ " + strings.Join(q, ", ") + " }"
}

func elements(rs []ipset.Range) string {
	s := make([]string, len(rs))
	for i, r := range rs {
		s[i] = r.String()
	}
	return strings.Join(s, ", ")
}

// usedObjects lists the objects that rules refer to.
func usedObjects(c model.Config) map[string]bool {
	used := map[string]bool{}
	mark := func(l *[]string) {
		for _, o := range model.List(l) {
			used[o] = true
		}
	}
	for _, p := range c.Policies {
		mark(p.Sources)
		mark(p.Destinations)
	}
	for _, s := range c.SourceNat {
		mark(s.Sources)
		mark(s.Destinations)
	}
	for _, d := range c.DestinationNat {
		mark(d.Sources)
	}
	for _, f := range objectUsers {
		l := f(c)
		mark(&l)
	}
	return used
}

// FastPathPorts returns the ports whose traffic can use the kernel flow table:
// physical ports, and bonds in place of their members. VLANs, bridges and PPPoE
// on top of them are found by the kernel. A port with a shaped connection stays
// out, because the flow table takes packets before they reach the shaper, and so
// do the ports of a bridge with a spanning tree.
func FastPathPorts(c model.Config) []string {
	member := map[string]bool{}
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeBond {
			for _, m := range model.List(i.Members) {
				member[m] = true
			}
		}
	}
	shaped := map[string]bool{}
	var mark func(name string)
	mark = func(name string) {
		i, ok := model.FindInterface(c, name)
		if !ok || shaped[name] {
			return
		}
		shaped[name] = true
		mark(model.Str(i.Parent))
		if i.Type == api.InterfaceTypeBridge {
			for _, m := range model.List(i.Members) {
				mark(m)
			}
		}
	}
	for _, s := range ActiveShaping(c) {
		mark(s.Interface)
	}
	// The flow table remembers the port below a bridge where a connection went out. When the
	// spanning tree chooses another way, packets would go on to a port that forwards no more.
	for _, i := range c.Interfaces {
		if len(model.List(i.Members)) > 1 && model.SpanningProtocol(c, i) != api.SpanningTreeProtocolOff {
			mark(i.Name)
		}
	}
	var out []string
	for _, i := range c.Interfaces {
		if (i.Type == api.InterfaceTypeEthernet || i.Type == api.InterfaceTypeBond) && !member[i.Name] && !shaped[i.Name] {
			out = append(out, i.Name)
		}
	}
	slices.Sort(out)
	return out
}

// Ruleset writes the complete nftables ruleset. fastPath lists the ports to
// put in the flow table; they must exist when the ruleset is loaded.
func Ruleset(c model.Config, contents objects.Contents, fastPath []string) string {
	return ruleset(c, contents, Steering{}, nil, nil, fastPath)
}

func ruleset(c model.Config, contents objects.Contents, steer Steering, guests []SignedIn, isolated []Isolated, fastPath []string) string {
	contents = WithNat64(c, contents)
	n := &nft{c: c, written: map[string]bool{}, contents: contents, used: usedObjects(c), macs: map[string]bool{}, via: viaLink(c), vrfOf: model.VrfOf(c), paths: paths(c), steer: steer}
	zones := map[string]api.Zone{}
	for _, z := range c.Zones {
		if len(z.Interfaces) > 0 {
			zones[z.Name] = z
		}
	}
	n.line("# Written by kvguardd. Changes made here are lost.")
	n.line("table %s", Table)
	n.line("delete table %s", Table)
	n.line("table %s {", Table)
	n.sets()
	n.macSets()
	if len(fastPath) > 0 {
		n.line("  flowtable fast {")
		n.line("    hook ingress priority filter")
		n.line("    devices = %s", quoted(fastPath))
		n.line("    counter")
		n.line("  }")
		n.line("  chain %s { %s; }", fastPathChain, toFastPath)
	}
	for _, p := range c.Policies {
		n.line("  counter policy_%s { }", p.Name)
	}
	offers := map[string]bool{}
	for _, l := range model.Listeners(c) {
		if name := offeredBy(l); name != "" && !offers[name] {
			offers[name] = true
			n.line("  counter policy_%s { }", name)
		}
	}
	n.userSets()
	n.timeSets()
	n.dnsFilterSet()
	for _, p := range LearningPolicies(c) {
		for _, v4 := range []bool{true, false} {
			typ := "ipv6_addr"
			if v4 {
				typ = "ipv4_addr"
			}
			n.line("  set %s { type %s; flags dynamic,timeout; timeout %s; size 65535; }", LearnSet(v4, p.Name), typ, learnTimeout)
		}
	}
	n.threats()
	n.guestChains(guests)
	n.quarantineChains(isolated)
	n.guards()
	n.appSets()
	n.antiSpoof()
	n.vrfConnections()
	n.tagging(zones)
	n.policyRoutes(zones)
	n.accelerate()
	n.proxied()
	n.input(zones)
	n.bandwidths(zones)
	n.forward(zones, len(fastPath) > 0)
	n.nat(zones)
	n.dns64Filter()
	n.decrypt(zones)
	n.line("}")
	return n.String()
}

// The rule that puts connections on the fast path has a chain of its own, so
// that FastPathFresh can take it away for a moment.
const fastPathChain, toFastPath = "fast_path", "flow add @fast"

// FastPathFresh forgets all connections of the fast path and leaves it closed
// and without ports. Taking ports off is not enough: the kernel keeps the
// connections for a while, and they go on as before when the ports come back.
func FastPathFresh() string {
	return fmt.Sprintf("flush chain %[1]s %[2]s\ndelete flowtable %[1]s fast\nadd flowtable %[1]s fast { hook ingress priority filter; counter; }\n", Table, fastPathChain)
}

// FastPathOpen lets connections in again, once all ports are back. A connection
// that comes while the port of a VLAN is missing would stay on the slow path in
// one direction until it ends.
func FastPathOpen() string {
	return fmt.Sprintf("flush chain %[1]s %[2]s\nadd rule %[1]s %[2]s %[3]s\n", Table, fastPathChain, toFastPath)
}

// FastPathOff takes ports off the fast path, so all packets pass the normal way.
func FastPathOff(ports []string) string {
	return fmt.Sprintf("delete flowtable %s fast { devices = %s; }\n", Table, quoted(ports))
}

// FastPathOn puts ports back that FastPathOff removed.
func FastPathOn(ports []string) string {
	return fmt.Sprintf("add flowtable %s fast { hook ingress priority filter; devices = %s; counter; }\n", Table, quoted(ports))
}

func (n *nft) sets() {
	n.stoppedSets()
	for _, a := range n.c.Addresses {
		if !n.used[a.Name] {
			continue
		}
		for _, v4 := range []bool{true, false} {
			typ := "ipv6_addr"
			if v4 {
				typ = "ipv4_addr"
			}
			n.line("  set %s {", setName(v4, a.Name))
			n.line("    type %s", typ)
			n.line("    flags interval")
			if rs := ipset.Family(n.contents[a.Name], v4); len(rs) > 0 {
				n.line("    elements = { %s }", elements(rs))
			}
			n.line("  }")
		}
	}
}

// UpdateSets writes the commands that replace the contents of all object sets
// in one step, leaving the rules and connections alone.
func UpdateSets(c model.Config, contents objects.Contents) string {
	var b strings.Builder
	contents = WithNat64(c, contents)
	used := usedObjects(c)
	for _, a := range c.Addresses {
		if !used[a.Name] {
			continue
		}
		for _, v4 := range []bool{true, false} {
			fmt.Fprintf(&b, "flush set %s %s\n", Table, setName(v4, a.Name))
			if rs := ipset.Family(contents[a.Name], v4); len(rs) > 0 {
				fmt.Fprintf(&b, "add element %s %s { %s }\n", Table, setName(v4, a.Name), elements(rs))
			}
		}
	}
	for _, a := range c.Addresses {
		if !used[a.Name] || !objects.HardwareChanges(c, a.Name) {
			continue
		}
		fmt.Fprintf(&b, "flush set %s %s\n", Table, macSet(a.Name))
		if macs := contents.MACs(c, a.Name); len(macs) > 0 {
			fmt.Fprintf(&b, "add element %s %s { %s }\n", Table, macSet(a.Name), strings.Join(macs, ", "))
		}
	}
	updateUserSets(&b, c, contents)
	updateTimeSets(&b, c)
	return b.String()
}

func (n *nft) antiSpoof() {
	// The sender must be reachable through the interface the packet came from.
	// Any of several routes will do, so more than one internet line works.
	n.line("  chain antispoof {")
	n.line("    type filter hook prerouting priority raw; policy accept;")
	// The kernel shows a packet a second time, as if it came from the VRF.
	open := vrfNames(n.c)
	for _, i := range n.c.Interfaces {
		if model.Bool(i.AnySource) {
			open = append(open, i.Name)
		}
	}
	if len(open) > 0 {
		n.line("    iifname %s accept", quoted(open))
	}
	n.trustLink()
	if model.Decrypts(n.c) {
		n.line("    %saccept", clearLeg)
	}
	if model.Accelerates(n.c) {
		// The firewall that sent it here has checked it, and so have we when
		// it came through the tunnel.
		n.line(`    iifname "%s" accept`, model.AccelerationInterface)
	}
	if ports := proxyInterfaces(n.c); len(ports) > 0 {
		// Only the proxy can send there, and it knows the sender for sure.
		n.line("    iifname %s accept", quoted(ports))
	}
	n.line("    icmpv6 type { nd-router-advert, nd-neighbor-solicit } accept")
	if ways := n.waysBack(); len(ways) == 0 {
		n.line("    fib saddr . iif oif missing drop")
	} else {
		// Through a way out of policy routes, anyone may send who is not known
		// to be elsewhere. The mark makes the lookup use its routing table.
		for _, w := range ways {
			n.line(`    iifname "%s" %smeta mark set meta mark and %#x or %#x`, w.iface, w.family, otherMarks, w.mark()|returnFlag)
		}
		if t := linkNames(n.c, func(model.OverlayLink) bool { return true }); len(t) > 0 {
			// Another site may use any of its tunnels, not only the one that
			// we prefer. The lookup only shows the preferred one.
			n.line("    iifname %s fib saddr . mark oifname %s meta mark set meta mark and %#x accept", quoted(t), quoted(t), otherMarks)
		}
		n.line("    fib saddr . mark . iif oif missing drop")
		n.line("    meta mark set meta mark and %#x", otherMarks)
	}
	n.line("  }")
}

var accessRules = map[api.ZoneAccess][]string{
	api.ZoneAccessSsh:  {"tcp dport 22 accept"},
	api.ZoneAccessPing: {"icmp type echo-request accept", "icmpv6 type echo-request accept"},
	api.ZoneAccessDns:  {"meta l4proto { tcp, udp } th dport 53 accept"},
	api.ZoneAccessNtp:  {"udp dport 123 accept"},
}

func (n *nft) input(zones map[string]api.Zone) {
	n.line("  chain input {")
	n.line("    type filter hook input priority filter; policy drop;")
	n.quarantineGate("input")
	n.onlyHere()
	n.line("    ct state vmap { established : accept, related : accept, invalid : drop }")
	n.line(`    iifname "lo" accept`)
	n.decoyInput()
	n.line("    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, mld-listener-query } ip6 hoplimit { 1, 255 } accept")
	var clients, clients6 []string
	for _, i := range n.c.Interfaces {
		if i.Mode == api.InterfaceModeDhcp {
			clients = append(clients, i.Name)
			if model.AsksDHCPv6(i) {
				clients6 = append(clients6, i.Name)
			}
		}
	}
	if len(clients) > 0 {
		n.line("    iifname %s udp dport 68 udp sport 67 accept", quoted(clients))
	}
	if len(clients6) > 0 {
		n.line("    iifname %s ip6 saddr fe80::/10 udp dport 546 udp sport 547 accept", quoted(clients6))
	}
	var servers []string
	for _, d := range n.c.Dhcp {
		servers = append(servers, d.Interface)
	}
	if len(servers) > 0 {
		n.line("    iifname %s udp dport 67 accept", quoted(servers))
	}
	pairs := n.pairs(zones, true)
	for _, k := range pairs {
		for _, m := range from(n.vrfOf, zones[k.from].Interfaces) {
			n.line("    %sjump from_%s_to_%s", m, k.from, k.to)
		}
	}
	for _, f := range inputRules {
		for _, l := range f(n.c) {
			n.line("    %s", l)
		}
	}
	n.appsManageNothing()
	for _, z := range n.c.Zones {
		if _, ok := zones[z.Name]; ok && z.Access != nil && len(*z.Access) > 0 {
			for _, m := range from(n.vrfOf, z.Interfaces) {
				n.line("    %sjump access_%s", m, z.Name)
			}
		}
	}
	n.refusedHere(zones)
	n.line("  }")
	for _, z := range n.c.Zones {
		if _, ok := zones[z.Name]; ok && z.Access != nil && len(*z.Access) > 0 {
			n.line("  chain access_%s {", z.Name)
			for _, a := range *z.Access {
				if a == api.ZoneAccessHttps {
					n.line("    tcp dport { %s, %d } accept", ports(webPorts(n.c)), model.TrustPort)
				}
				if a == api.ZoneAccessApi {
					n.line("    tcp dport { %s } accept", ports(webPorts(n.c)))
				}
				for _, r := range accessRules[a] {
					n.line("    %s", r)
				}
				if a == api.ZoneAccessCentral && model.IsServer(n.c) {
					n.line("    tcp dport %d accept", model.CentralServerPort(n.c))
				}
			}
			n.line("  }")
		}
	}
	n.policies(pairs)
}

type pair struct{ from, to string }

// pairs lists the zone pairs that policies are about, either those to the
// firewall itself or the others.
func (n *nft) pairs(zones map[string]api.Zone, toFirewall bool) []pair {
	var out []pair
	add := func(from, to string) {
		k := pair{from, to}
		_, okFrom := zones[from]
		_, okTo := zones[to]
		if toFirewall {
			okTo = to == model.Firewall
		}
		if okFrom && okTo && !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	// Some policies are for any zone, and need a place in every pair.
	each := func(from, to string) {
		froms, tos := []string{from}, []string{to}
		if from == "" {
			froms = zoneNames(n.c)
		}
		if to == "" {
			tos = append(zoneNames(n.c), model.Firewall)
		}
		for _, f := range froms {
			for _, t := range tos {
				add(f, t)
			}
		}
	}
	for _, p := range n.c.Policies {
		if !model.Bool(p.Disabled) {
			each(p.From, p.To)
		}
	}
	for _, s := range model.List(n.c.Standards) {
		if !model.Bool(s.Disabled) && model.Bool(s.Quiet) && !toFirewall {
			each(model.Str(s.From), s.To)
		}
	}
	return out
}

func zoneNames(c model.Config) []string {
	var out []string
	for _, z := range c.Zones {
		out = append(out, z.Name)
	}
	return out
}

// about reports whether p is asked about traffic between the zones of k.
func (k pair) about(p api.Policy) bool {
	return !model.Bool(p.Disabled) && (p.From == "" || p.From == k.from) && (p.To == "" || p.To == k.to)
}

// refusedHere logs what the firewall itself does not accept. The policy of the
// chain drops it.
func (n *nft) refusedHere(zones map[string]api.Zone) {
	for _, z := range n.c.Zones {
		if _, ok := zones[z.Name]; ok && model.Quiet(n.c, z.Name, model.Firewall) {
			for _, m := range from(n.vrfOf, z.Interfaces) {
				n.line("    %sdrop", m)
			}
		}
	}
	// Not what devices tell everybody all the time.
	n.line("    fib daddr type local limit rate 10/second burst 20 packets %s", logTo(true, "", api.EventActionDeny))
}

func (n *nft) forward(zones map[string]api.Zone, fastPath bool) {
	pairs := n.pairs(zones, false)
	n.line("  chain forward {")
	n.line("    type filter hook forward priority filter; policy drop;")
	n.line("    tcp flags syn / syn,rst tcp option maxseg size set rt mtu")
	n.mobileSix(false)
	n.hubLoop()
	// First, so that no translation is a way around it.
	n.quarantineGate("forward")
	n.guestGate()
	n.endStopped()
	n.translated(zones)
	n.mapT()
	n.useBandwidth()
	modes := model.IpsModes(n.c)
	identify := model.IdentifiesApps(n.c)
	offload := n.notAcross() + "ct state established "
	if identify {
		offload += appSettled
	}
	if len(modes) > 0 {
		offload += notInspected
	}
	offload += notAccelerated(n.c) + notProxied(n.c) + notPrioritized(n.c)
	offload += n.noBandwidth()
	offload += "meta l4proto { tcp, udp } "
	if fastPath && len(n.paths) == 0 {
		n.line("    %sjump %s", offload, fastPathChain)
	} else if fastPath {
		// The kernel finds the way of both directions with the mark of this
		// packet, so a marked connection waits for a packet with the mark.
		n.line("    %sct mark and %#x == 0 jump %s", offload, pathMask, fastPathChain)
		n.line("    %s%smeta mark and %#x != 0 jump %s", offload, n.slowPath(), pathMask, fastPathChain)
	}
	if identify {
		n.identifyFirst()
	}
	for _, m := range modes {
		n.line("    ct state { established, related } %sgoto inspect_%s", inspectedBy(m), m)
	}
	if identify {
		n.identified(modes)
	}
	n.line("    ct state vmap { established : accept, related : accept, invalid : drop }")
	n.line("    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, nd-redirect } drop")
	n.fromLink()
	n.appParts()
	var decide []string
	decide = append(decide, n.between(zones, pairs, "")...)
	decide = append(decide, "limit rate 10/second burst 20 packets "+logTo(true, "", api.EventActionDeny))
	n.line("    %s", strings.Join(decide, "\n    "))
	n.line("  }")
	if identify {
		n.identify(decide)
		n.inspectWaiting(zones, modes)
	}
	n.inspect(modes)
	n.policies(pairs)
}

// between writes the jumps to the chains of pairs. Their names start with prefix.
func (n *nft) between(zones map[string]api.Zone, pairs []pair, prefix string) []string {
	m := map[string][]string{}
	for _, k := range pairs {
		for _, a := range zones[k.from].Interfaces {
			in := "iifname"
			if n.vrfOf[a] != "" {
				in = "meta sdifname"
			}
			for _, b := range n.waysInto(zones[k.to]) {
				m[in] = append(m[in], fmt.Sprintf(`"%s" . "%s" : jump %sfrom_%s_to_%s`, a, b, prefix, k.from, k.to))
			}
		}
	}
	var out []string
	for _, in := range []string{"iifname", "meta sdifname"} {
		if len(m[in]) > 0 {
			out = append(out, fmt.Sprintf("%s . oifname vmap { %s }", in, strings.Join(m[in], ", ")))
		}
	}
	return out
}

// matched writes what else happens with a connection that p matches.
func (n *nft) matched(p api.Policy) {
	if model.Str(p.AddSourceTo) != "" {
		n.line("    update @%s { ip saddr }", LearnSet(true, p.Name))
		n.line("    update @%s { ip6 saddr }", LearnSet(false, p.Name))
	}
	n.setBandwidth(p)
}

// policies writes the chains of the policies between the zones of pairs.
func (n *nft) policies(pairs []pair) {
	unsure := map[string]bool{} // policies after one that denies apps
	late := map[string]bool{}   // policies after one that waits for the app
	for _, k := range pairs {
		denied, waits := false, false
		for _, p := range n.c.Policies {
			if k.about(p) {
				unsure[p.Name] = denied
				late[p.Name] = late[p.Name] || waits
				waits = waits || p.Action == api.PolicyActionAllow && (denied || len(model.List(p.Apps)) > 0 || model.Str(p.WebFilter) != "" || model.IdentifiesAll(n.c))
				denied = denied || len(model.List(p.Apps)) > 0 && p.Action != api.PolicyActionAllow
			}
		}
		n.line("  chain from_%s_to_%s {", k.from, k.to)
		for _, p := range n.c.Policies {
			if k.about(p) {
				n.line("    %sjump policy_%s", during(p.During), p.Name)
			}
		}
		if k.to != model.Firewall && model.Quiet(n.c, k.from, k.to) {
			n.line("    drop")
		}
		n.line("  }")
	}
	for _, p := range n.c.Policies {
		if !slices.ContainsFunc(pairs, func(k pair) bool { return k.about(p) }) || n.written[p.Name] {
			continue
		}
		n.written[p.Name] = true
		n.dnsPorts = nil
		if p.To == model.Firewall {
			n.dnsPorts = dnsPorts(n.c)
		}
		verdict := n.verdict(p)
		counter := fmt.Sprintf("counter name policy_%s ", p.Name)
		if p.Action == api.PolicyActionContinue && p.To != model.Firewall && model.IdentifiesApps(n.c) {
			// A connection comes here again once its app is known, and again after
			// a web filter judged it. It is written down once, but gets its
			// bandwidth each time. After a policy that waits for the app, the
			// second time can be the first one that comes this far.
			once := appUnknown
			if late[p.Name] || len(model.List(p.Apps)) > 0 {
				once = fmt.Sprintf("meta mark and 0x%08x == 0 ", judged)
			}
			n.line("  chain note_%s {", p.Name)
			n.line("    %s%s%s", once, counter, verdict)
			n.line("  }")
			counter, verdict = "", "goto note_"+p.Name
		}
		if model.Str(p.AddSourceTo) != "" || model.PolicyBandwidth(n.c, p) != 0 {
			// A separate chain, so a full set does not stop the verdict.
			n.line("  chain matched_%s {", p.Name)
			n.matched(p)
			n.line("    %s", verdict)
			n.line("  }")
			verdict = "goto matched_" + p.Name
		}
		if model.PolicyDecrypts(n.c, p) {
			verdict = n.withoutQUIC(p, verdict)
		}
		verdict = counter + verdict
		if n.appGate(p, unsure[p.Name], verdict) {
			verdict = "goto app_" + p.Name
		}
		// Before the app is known, because later packets are not counted.
		verdict = n.guarded(p, "", verdict)
		n.line("  chain %s {", n.userGate(p))
		n.line("%s", "    "+strings.Join(marked(p.Dscp, n.match(p.Sources, p.Destinations, p.Services, n.tagged(p.Tags)+verdict)), "\n    "))
		n.line("  }")
	}
}

var verdicts = map[api.PolicyAction]string{
	api.PolicyActionAllow:  "accept",
	api.PolicyActionDeny:   "drop",
	api.PolicyActionReject: "reject with icmpx type admin-prohibited",
}

// verdict writes what happens to a connection that p matches. All ways to match
// a policy end here.
func (n *nft) verdict(p api.Policy) string {
	if p.Action == api.PolicyActionContinue && !model.Bool(p.Log) {
		return "return"
	}
	if p.Action == api.PolicyActionContinue {
		return fmt.Sprintf(`log prefix "%s %s %s" group %d snaplen 128`, NotePrefix, p.Name, p.Action, LogGroup)
	}
	v, end := setTag(n.c, p.SetTag), verdicts[p.Action]
	allowed := uint32(0)
	if p.To != model.Firewall && model.IdentifiesApps(n.c) {
		end, allowed = n.decided(p), appAllowed
	}
	mode := model.PolicyIps(n.c, p)
	if model.Bool(p.Log) || mode != "" || model.FollowsConnections(n.c) {
		v += logTo(model.Bool(p.Log), p.Name, api.EventAction(p.Action)) + " "
	}
	if mode != "" {
		return v + fmt.Sprintf("ct mark set ct mark and 0x%08x or 0x%08x goto inspect_%s", ^uint32(markMask), marks[mode]|allowed, mode)
	}
	return v + end
}

// match writes a rule for every combination of source, destination and service.
func (n *nft) match(sources, destinations, services *[]string, verdict string) []string {
	var addr []string
	src, dst := model.List(sources), model.List(destinations)
	if len(src) == 0 && len(dst) == 0 {
		addr = []string{""}
	} else {
		if len(src) == 0 {
			src = []string{""}
		}
		if len(dst) == 0 {
			dst = []string{""}
		}
		for _, v4 := range []bool{true, false} {
			ip := "ip6"
			if v4 {
				ip = "ip"
			}
			for _, s := range src {
				for _, d := range dst {
					m := ""
					if s != "" {
						m += fmt.Sprintf("%s saddr @%s ", ip, setName(v4, s))
					}
					if d != "" {
						m += fmt.Sprintf("%s daddr @%s ", ip, setName(v4, d))
					}
					addr = append(addr, m)
					if n.macs[s] && (v4 || d != "") {
						// Also before the IP address of the device is known.
						m = fmt.Sprintf("ether saddr @%s ", macSet(s))
						if d != "" {
							m = fmt.Sprintf("%s daddr @%s ", ip, setName(v4, d)) + m
						}
						addr = append(addr, m)
					}
				}
			}
		}
	}
	var rules []string
	for _, a := range addr {
		for _, s := range n.services(model.List(services)) {
			rules = append(rules, a+s+verdict)
		}
	}
	return rules
}

// services writes the protocol and port matches for a list of service objects.
func (n *nft) services(names []string) []string {
	if len(names) == 0 {
		return []string{""}
	}
	byName := map[string]api.Service{}
	for _, s := range n.c.Services {
		byName[s.Name] = s
	}
	all := map[string]bool{}
	ports := map[string][]ipset.Range{} // ports stand in as IPv4 addresses, to merge them
	icmp := false
	seen := map[string]bool{}
	var add func(string)
	add = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		s := byName[name]
		switch s.Protocol {
		case api.ServiceProtocolGroup:
			for _, m := range model.List(s.Members) {
				add(m)
			}
		case api.ServiceProtocolIcmp:
			icmp = true
		default:
			proto := string(s.Protocol)
			if len(model.List(s.Ports)) == 0 {
				all[proto] = true
			}
			for _, p := range model.List(s.Ports) {
				if from, to, err := model.PortRange(p); err == nil {
					ports[proto] = append(ports[proto], ipset.Range{From: portAddr(from), To: portAddr(to)})
				}
			}
		}
	}
	for _, name := range names {
		add(name)
	}
	var out []string
	for _, proto := range []string{"tcp", "udp", "esp", "ah", "gre"} {
		if all[proto] {
			out = append(out, "meta l4proto "+proto+" ")
		} else if len(ports[proto]) > 0 {
			var ps []string
			for _, r := range ipset.Merge(ports[proto]) {
				if from, to := portOf(r.From), portOf(r.To); from == to {
					ps = append(ps, fmt.Sprint(from))
				} else {
					ps = append(ps, fmt.Sprintf("%d-%d", from, to))
				}
			}
			out = append(out, fmt.Sprintf("%s dport { %s } ", proto, strings.Join(ps, ", ")))
			// Some questions are answered on another port. Policies about DNS have
			// to match all the same.
			if len(n.dnsPorts) > 0 && slices.ContainsFunc(ports[proto], func(r ipset.Range) bool { return portOf(r.From) <= 53 && portOf(r.To) >= 53 }) {
				for _, p := range n.dnsPorts {
					out = append(out, fmt.Sprintf("%s dport %d ct original proto-dst 53 ", proto, p))
				}
			}
		}
	}
	if icmp {
		out = append(out, "meta l4proto { icmp, ipv6-icmp } ")
	}
	return out
}

// otherFamily reports whether a match is only about the other kind of IP
// addresses.
func otherFamily(m string, v4 bool) bool {
	return strings.Contains(m, "ip6 ") && v4 || strings.Contains(" "+m, " ip ") && !v4
}

func portAddr(p int) netip.Addr { return netip.AddrFrom4([4]byte{0, 0, byte(p >> 8), byte(p)}) }

func portOf(a netip.Addr) int { b := a.As4(); return int(b[2])<<8 | int(b[3]) }

// byTable divides interfaces into those of the main routing table and those in
// a VRF.
func (n *nft) byTable(interfaces []string) (main, vrf []string) {
	for _, i := range interfaces {
		if n.vrfOf[i] == "" {
			main = append(main, i)
		} else {
			vrf = append(vrf, i)
		}
	}
	return main, vrf
}

// seenAs names where packets from interfaces seem to come from when they leave.
// For an interface in a VRF that is the VRF.
func (n *nft) seenAs(interfaces []string) []string {
	var out []string
	for _, i := range interfaces {
		if v := n.vrfOf[i]; v != "" {
			i = v
		}
		if !slices.Contains(out, i) {
			out = append(out, i)
		}
	}
	return out
}

func (n *nft) nat(zones map[string]api.Zone) {
	n.line("  chain dstnat {")
	n.line("    type nat hook prerouting priority dstnat; policy accept;")
	n.quarantineNotice()
	n.decoyRedirect()
	for _, r := range n.c.DestinationNat {
		z, ok := zones[r.From]
		if model.Bool(r.Disabled) || !ok {
			continue
		}
		l, err := model.ForwardPorts(n.c, r)
		if err != nil {
			continue
		}
		ports := l[0]
		if len(l) > 1 {
			ports = "{ " + strings.Join(l, ", ") + " }"
		}
		target, ip, family := r.Target, "ip", "ipv4"
		if !isV4(r.Target) {
			ip, family = "ip6", "ipv6"
		}
		if p := model.Str(r.TargetPort); p != "" {
			target = net.JoinHostPort(target, p)
		}
		// The addresses of a VRF are not in the main table of local addresses.
		main, vrf := n.byTable(z.Interfaces)
		for i, ifs := range [][]string{main, vrf} {
			if len(ifs) == 0 {
				continue
			}
			dst := []string{"fib daddr type local", "fib daddr . iif type local"}[i]
			if a := model.Str(r.Address); a != "" {
				dst = ip + " daddr " + a
			}
			for _, m := range marked(r.Dscp, each(fromUsers(r.Name, r.Users, true), n.match(r.Sources, nil, nil, ""))) {
				if otherFamily(m, ip == "ip") {
					continue
				}
				m += during(r.During)
				n.line("    iifname %s meta nfproto %s %s %s%s%s dport %s dnat %s to %s", quoted(ifs), family, dst, m, n.tagged(r.Tags), r.Protocol, ports, ip, target)
			}
		}
	}
	n.guestRedirect()
	n.prefixNat(zones, false)
	for _, l := range n.proxyRedirects() {
		n.line("    %s", l)
	}
	for _, f := range dstnatRules {
		for _, l := range f(n.c) {
			n.line("    %s", l)
		}
	}
	n.line("  }")
	n.webRedirectHere()
	n.line("  chain srcnat {")
	n.line("    type nat hook postrouting priority srcnat; policy accept;")
	if model.Accelerates(n.c) {
		n.line("    %saccept", lineSide) // done on the plain side
	}
	n.memberNat()
	n.prefixNat(zones, true)
	for _, r := range n.c.SourceNat {
		z, ok := zones[r.To]
		if _, _, prefix := model.PrefixNat(r); model.Bool(r.Disabled) || !ok || prefix {
			continue
		}
		from := []string{""}
		if f := model.Str(r.From); f != "" {
			fz, ok := zones[f]
			if !ok {
				continue
			}
			from = []string{"iifname " + quoted(n.seenAs(fz.Interfaces)) + " "}
			if l := n.linkSources(fz, z.Interfaces); l != "" {
				from = append(from, l)
			}
		}
		for _, v4 := range []bool{true, false} {
			ip, family, action := "ip", "ipv4", "masquerade"
			if !v4 {
				ip, family = "ip6", "ipv6"
			}
			if a := model.Str(r.Address); a != "" {
				if isV4(a) != v4 {
					continue
				}
				action = "snat " + ip + " to " + a
			} else if model.Bool(r.Keep) {
				action = "return"
			} else if !v4 && !model.Bool(r.Ipv6) {
				continue
			}
			sources := []string{""}
			if l := model.List(r.Sources); len(l) > 0 {
				sources = nil
				for _, o := range l {
					sources = append(sources, ip+" saddr @"+setName(v4, o)+" ")
				}
			}
			if l := model.List(r.Destinations); len(l) > 0 {
				var both []string
				for _, s := range sources {
					for _, o := range l {
						both = append(both, s+ip+" daddr @"+setName(v4, o)+" ")
					}
				}
				sources = both
			}
			if len(model.List(r.Users)) > 0 {
				i := 0
				if !v4 {
					i = 1
				}
				sources = each(fromUsers(r.Name, r.Users, false)[i:i+1], sources)
			}
			services, priority := n.services(model.List(r.Services)), dscpMatches(r.Dscp, ip+" ")[0]
			for _, f := range from {
				if !v4 && strings.Contains(f, "ip saddr") {
					continue
				}
				for _, s := range sources {
					for _, svc := range services {
						n.line("    %soifname %s meta nfproto %s %s%s%s%s%s", f, quoted(z.Interfaces), family, s+priority, svc, during(r.During), n.tagged(r.Tags), action)
					}
				}
			}
		}
	}
	n.translatedNat(zones)
	n.mobileSix(true)
	n.line("  }")
}

// prefixNat replaces the network part of addresses and keeps the rest, for
// traffic that leaves (out) or for traffic from outside to such an address.
func (n *nft) prefixNat(zones map[string]api.Zone, out bool) {
	for _, r := range n.c.SourceNat {
		z, ok := zones[r.To]
		inside, outside, prefix := model.PrefixNat(r)
		if model.Bool(r.Disabled) || !ok || !prefix {
			continue
		}
		ip := "ip6"
		if inside.Addr().Is4() {
			ip = "ip"
		}
		if out {
			from := ""
			if f := model.Str(r.From); f != "" {
				if len(zones[f].Interfaces) == 0 {
					continue
				}
				from = "iifname " + quoted(n.seenAs(zones[f].Interfaces)) + " "
			}
			n.line("    %soifname %s %s saddr %s snat %s prefix to %s saddr map { %s : %s }", from, quoted(z.Interfaces), ip, inside, ip, ip, inside, outside)
		} else {
			// The addresses of a VRF are not in the main table of local addresses.
			main, vrf := n.byTable(z.Interfaces)
			for i, ifs := range [][]string{main, vrf} {
				if len(ifs) > 0 {
					own := []string{"fib daddr", "fib daddr . iif"}[i]
					n.line("    iifname %s %s type != local %s daddr %s dnat %s prefix to %s daddr map { %s : %s }", quoted(ifs), own, ip, outside, ip, ip, outside, inside)
				}
			}
		}
	}
}
