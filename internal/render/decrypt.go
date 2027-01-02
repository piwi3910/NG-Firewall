package render

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

const (
	DecryptUnit   = "kvguard-decrypt.service"
	DecryptFile   = GeneratedDir + "/decrypt.json"
	DecryptSocket = "/run/kvguard-decrypt/control.sock"
)

// clearLeg matches what the two halves of the decrypting proxy send each other.
var clearLeg = fmt.Sprintf(`iifname "lo" meta mark and 0x%08x != 0 `, decrypt.Mark)

var decryptPorts = map[api.IpsMode]int{api.IpsModeDetect: model.DecryptPortDetect, api.IpsModeBlock: model.DecryptPortBlock}

func init() {
	features = append(features, decryption)
	inputRules = append(inputRules, decryptInput)
	objectUsers = append(objectUsers, func(c model.Config) []string {
		if !model.Decrypts(c) {
			return nil
		}
		out := neverOpened(c)
		for _, b := range model.Bypasses(c) {
			out = append(out, model.List(b.Sources)...)
		}
		return out
	})
}

// decryption runs the proxy while a policy needs it.
func decryption(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.Decrypts(c) {
		return
	}
	var d api.Decryption
	if c.Decryption != nil {
		d = *c.Decryption
	}
	s := decrypt.Settings{
		Detect: model.DecryptPortDetect, Block: model.DecryptPortBlock, Clear: model.DecryptPortClear,
		DetectMark: marks[api.IpsModeDetect], BlockMark: marks[api.IpsModeBlock],
		ExceptHosts: model.List(d.ExceptHosts), DecryptAll: model.Bool(d.DecryptAll),
		Check: model.DecryptPortCheck, Servers: model.DecryptPortServers, Inside: model.DecryptPortInside, ModeMask: markMode,
		StopOnFailure: d.OnFailure != nil && *d.OnFailure == api.DecryptionOnFailureDeny,
	}
	s.Scan = scanning(c)
	if len(paths(c)) > 0 {
		s.WayMask, s.WayBack = pathMask, returnFlag
	}
	if len(model.List(c.Tags)) > 0 {
		s.TagMask = model.TagMask
	}
	labels := model.DecryptLabels(c)
	if model.IdentifiesApps(c) || len(labels) > 0 {
		s.Apps = model.OwnApps(c)
	}
	for _, p := range c.Policies {
		label, ok := labels[p.Name]
		if !ok {
			continue
		}
		x := decrypt.Policy{Label: label, Name: p.Name, Apps: model.List(p.Apps), Action: p.Action, Mark: marks[model.PolicyIps(c, p)],
			Log: model.Bool(p.Log), Scan: model.PolicyScan(c, p), Files: model.PolicyFiles(c, p), Ai: model.PolicyAi(c, p), Tenants: model.PolicyTenants(c, p)}
		if t := model.PolicyTls(c, p); t != api.PolicyTlsOwnServers {
			x.Tls = t
		}
		if _, number := webFilter(c, p); number > 0 {
			x.WebFilter, s.WebFilters = model.Str(p.WebFilter), websites.Filters(c)
		}
		if x.Ai != "" {
			g, _ := model.AiGateway(c)
			s.AiGateway, s.StopAi = AiGatewayTaken, g.OnFailure != nil && *g.OnFailure == api.AiGatewayOnFailureDeny
		}
		if t, ok := model.Tag(c, model.Str(p.SetTag)); ok {
			x.Tag = uint32(t.Number)
		}
		if model.Str(p.AddSourceTo) != "" {
			x.Learn4, x.Learn6 = Table+" "+LearnSet(true, p.Name), Table+" "+LearnSet(false, p.Name)
		}
		s.Policies = append(s.Policies, x)
	}
	extra := model.ExtraLabels(c)
	for _, t := range model.TenantsInUse(c) {
		r := decrypt.Restriction{Name: t.Name}
		for _, x := range model.List(t.Services) {
			for _, h := range model.TenantHeaders(x) {
				if n, ok := extra[model.BypassName(t.Name, x.Service)]; ok {
					h.Bypass = n + 1
				}
				r.Services = append(r.Services, h)
			}
		}
		s.Tenants = append(s.Tenants, r)
	}
	if n, ok := extra[model.ProxiedLabel]; ok {
		s.Proxied, s.ProxyTenants = n+1, model.ProxyTenants(c)
	}
	slices.SortFunc(s.Policies, func(a, b decrypt.Policy) int { return a.Label - b.Label })
	b, _ := json.MarshalIndent(s, "", "  ")
	r.Files[DecryptFile] = File{Content: string(b) + "\n", Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: DecryptUnit, Files: []string{DecryptFile}, Reload: true})
}

func decryptInput(c model.Config) []string {
	if !model.Decrypts(c) {
		return nil
	}
	// Only what a policy sent there, not someone who tries these ports.
	out := []string{fmt.Sprintf("ct status dnat ct mark and 0x%08x != 0 tcp dport { %d, %d } accept", markMode, model.DecryptPortDetect, model.DecryptPortBlock)}
	if slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return model.PolicyTls(c, p) == api.PolicyTlsCheck }) {
		out = append(out, fmt.Sprintf("ct status dnat tcp dport %d accept", model.DecryptPortCheck))
	}
	if model.Scans(c) {
		out = append(out, fmt.Sprintf("ct status dnat tcp dport %d-%d accept", model.ScanPortsOpen[api.AntivirusModeDetect], model.ScanPortsPlain[api.AntivirusModeBlock]))
	}
	if opensServers(c) {
		out = append(out, fmt.Sprintf("meta mark and 0x%08x != 0 meta l4proto tcp accept", decrypt.Mark))
	}
	return out
}

func opensServers(c model.Config) bool {
	return slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return model.PolicyTls(c, p) == api.PolicyTlsOwnServers })
}

func portSet(c model.Config) string { return "{ " + strings.Join(model.DecryptPorts(c), ", ") + " }" }

// interceptSet has all ports that the proxy may get connections to.
func interceptSet(c model.Config) string {
	if !model.ReadsPlain(c) {
		return portSet(c)
	}
	return "{ " + strings.Join(append(slices.Clone(model.WebPorts(c)), model.DecryptPorts(c)...), ", ") + " }"
}

// neverOpened lists the address objects whose connections stay closed.
func neverOpened(c model.Config) []string {
	if c.Decryption == nil {
		return nil
	}
	return model.List(c.Decryption.ExceptAddresses)
}

// exceptions writes a rule for each address object that is never decrypted.
func (n *nft) exceptions(match, verdict string) {
	for _, o := range neverOpened(n.c) {
		for _, v4 := range []bool{true, false} {
			ip := "ip6"
			if v4 {
				ip = "ip"
			}
			for _, side := range []string{"saddr", "daddr"} {
				n.line("    %s%s %s @%s %s", match, ip, side, setName(v4, o), verdict)
			}
		}
	}
}

// withoutQUIC refuses encrypted connections over UDP, which cannot be
// decrypted, so browsers use TCP instead.
func (n *nft) withoutQUIC(p api.Policy, verdict string) string {
	udp := "udp dport " + portSet(n.c) + " "
	n.line("  chain opened_%s {", p.Name)
	n.exceptions(udp, verdict)
	n.line("    %sreject", udp)
	n.line("    %s", verdict)
	n.line("  }")
	return "goto opened_" + p.Name
}

// decrypt writes the chains that send connections to the decrypting proxy, and
// what the proxy decrypted to the engines.
//
// A new connection meets the policies here before it is routed. When the first
// that matches decrypts, the proxy answers in place of the server. All other
// connections go on to the forward chain, where the policies decide as usual.
func (n *nft) decrypt(zones map[string]api.Zone) {
	if !model.Decrypts(n.c) {
		return
	}
	var pairs []pair
	for _, k := range n.pairs(zones, false) {
		if slices.ContainsFunc(n.c.Policies, func(p api.Policy) bool {
			return p.From == k.from && p.To == k.to && (model.PolicyIntercepts(n.c, p) || model.OnlyProxied(n.c, p))
		}) {
			pairs = append(pairs, k)
		}
	}
	n.extraLabels()
	n.line("  chain decrypt {")
	// After the port forwards: who comes in through one does not know our
	// certificate. The kernel skips this chain for them.
	n.line("    type nat hook prerouting priority dstnat + 5; policy accept;")
	n.restrictedDecrypt()
	if ports := model.GuestInterfaces(n.c); len(ports) > 0 {
		n.line("    iifname %s jump guest_decrypt", quoted(ports))
	}
	closed := ""
	if model.ReadsPlain(n.c) { // what is not encrypted anyway is still read
		closed = "tcp dport " + portSet(n.c) + " "
	}
	n.exceptions(closed, "accept")
	if len(model.ExtraLabels(n.c)) > 0 && len(pairs) > 0 {
		n.line("    tcp dport %s jump tenant_labels", portSet(n.c))
	}
	for _, k := range pairs {
		n.line("    iifname %s tcp dport %s fib daddr . mark oifname %s jump decrypt_%s_to_%s",
			quoted(zones[k.from].Interfaces), interceptSet(n.c), quoted(zones[k.to].Interfaces), k.from, k.to)
	}
	n.line("  }")
	labels := model.DecryptLabels(n.c)
	for _, k := range pairs {
		ps, byApp := model.DecryptWalk(n.c, k.from, k.to)
		var byAppBefore []string // rules for connections that an earlier policy decrypts for some apps
		if byApp {
			for _, p := range ps {
				if via, ok := n.intercepts(p); ok && len(model.List(p.Apps)) > 0 {
					if p.Guard != nil {
						byAppBefore = append(byAppBefore, fmt.Sprintf("%sct label %d jump guard_%s", via, labels[p.Name], p.Name))
					}
					byAppBefore = append(byAppBefore, fmt.Sprintf("%sct label %d goto decrypt_by_app", via, labels[p.Name]))
				}
			}
		}
		n.line("  chain decrypt_%s_to_%s {", k.from, k.to)
		for _, p := range n.c.Policies {
			if slices.ContainsFunc(ps, func(o api.Policy) bool { return o.Name == p.Name }) {
				n.line("    %sjump d_policy_%s", during(p.During), p.Name)
			} else if k.about(p) && p.Action == api.PolicyActionContinue && model.PolicyBandwidth(n.c, p) != 0 && len(model.List(p.Apps)) == 0 {
				n.line("    %sjump b_policy_%s", during(p.During), p.Name)
			}
		}
		for _, r := range byAppBefore {
			n.line("    %s", r)
		}
		n.line("  }")
		for _, p := range ps {
			verdict := "accept"
			switch {
			case byApp && len(model.List(p.Apps)) > 0:
				// Goes on, because the app is not known yet.
				verdict = fmt.Sprintf("ct label set %d return", labels[p.Name])
			case byApp:
				verdict = "goto d_decides_" + p.Name
				n.line("  chain d_decides_%s {", p.Name)
				n.line("    ct label set %d", labels[p.Name])
				via, ok := n.intercepts(p)
				if ok {
					if p.Guard != nil {
						n.line("    %sjump guard_%s", via, p.Name)
					}
					n.line("    %sgoto decrypt_by_app", via)
				}
				if !ok || via != "" {
					n.line("    %s", strings.Join(append(slices.Clone(byAppBefore), "accept"), "\n    "))
				}
				n.line("  }")
			case model.PolicyIntercepts(n.c, p):
				verdict = n.redirect(p)
			}
			n.line("  chain %s {", n.gate(p, "d_"))
			n.line("%s", "    "+strings.Join(marked(p.Dscp, n.match(p.Sources, p.Destinations, p.Services, n.tagged(p.Tags)+verdict)), "\n    "))
			n.line("  }")
		}
	}

	n.ownServers(zones)

	if len(labels) > 0 {
		// The proxy finds the app, and with it the policy. It gets the mode of
		// inspection from there as well.
		n.line("  chain decrypt_by_app {")
		n.line(`    log prefix "A - allow" group %d snaplen 128 ct mark set ct mark and 0x%08x or 0x%08x meta l4proto tcp redirect to :%d`,
			LogGroup, ^uint32(markMask), marks[api.IpsModeBlock], decryptPorts[api.IpsModeBlock])
		n.line("  }")
	}

	// What the client's half of the proxy sends has the addresses and ports of
	// the real connection, so signatures and the log see those. The kernel
	// tells the two apart by the zone.
	n.line("  chain clear_zone {")
	n.line("    type filter hook output priority raw; policy accept;")
	n.line("    meta mark and 0x%08x != 0 ct zone set %d", decrypt.Mark, decrypt.Zone)
	n.line("  }")
	n.line("  chain clear_in {")
	n.line("    type filter hook prerouting priority mangle; policy accept;")
	for _, f := range [][3]string{{"ipv4", "ip", "127.0.0.1"}, {"ipv6", "ip6", "[::1]"}} {
		n.line("    %sct direction original meta nfproto %s meta l4proto tcp tproxy %s to %s:%d accept", clearLeg, f[0], f[1], f[2], model.DecryptPortClear)
	}
	n.line("  }")
	n.line("  chain clear_out {")
	n.line("    type filter hook output priority filter; policy accept;")
	n.line("    meta mark and 0x%08x == 0 accept", decrypt.Mark)
	n.line("    ct mark and 0x%08x != 0 accept", markDone)
	for _, m := range model.IpsModes(n.c) {
		n.line("    meta mark and 0x%08x == 0x%08x ct mark set ct mark and 0x%08x or 0x%08x", markMode, marks[m], ^uint32(markMask), marks[m])
	}
	for _, m := range model.IpsModes(n.c) {
		n.line("    %sgoto inspect_%s", inspectedBy(m), m)
	}
	n.line("  }")
}

// intercepts reports whether connections of p go to the decrypting proxy, and matches
// those that do if it is only for what comes through the proxy for devices.
func (n *nft) intercepts(p api.Policy) (via string, ok bool) {
	if model.PolicyIntercepts(n.c, p) {
		return "", true
	}
	if model.OnlyProxied(n.c, p) {
		return "iifname " + quoted(proxyInterfaces(n.c)) + " ", true
	}
	return "", false
}

// extraLabels notes on a connection who is left out from tenant restrictions, and
// whether it comes through the proxy for devices.
func (n *nft) extraLabels() {
	labels := model.ExtraLabels(n.c)
	if len(labels) == 0 {
		return
	}
	n.line("  chain tenant_labels {")
	for _, b := range model.Bypasses(n.c) {
		set := fmt.Sprintf("ct label set %d", labels[b.Name])
		for _, m := range fromUsers(b.Name, b.Users, true) {
			if m != "" {
				n.line("    %s%s", m, set)
			}
		}
		if len(model.List(b.Sources)) > 0 {
			for _, m := range n.match(b.Sources, nil, nil, set) {
				n.line("    %s", m)
			}
		}
	}
	if l, ok := labels[model.ProxiedLabel]; ok {
		n.line("    iifname %s ct label set %d", quoted(proxyInterfaces(n.c)), l)
	}
	n.line("  }")
}

// redirect writes how a connection of p gets to the proxy. The proxy reports
// what it did, so a policy that logs waits for that.
func (n *nft) redirect(p api.Policy) string {
	tls, scan := model.PolicyTls(n.c, p), model.PolicyScan(n.c, p)
	return n.toProxy(p, "d_", func(what string) string {
		port := decryptPorts[model.PolicyIps(n.c, p)]
		switch {
		case tls == api.PolicyTlsCheck:
			port = model.DecryptPortCheck
		case scan != "":
			port = model.ScanPortsOpen[scan]
		}
		if !model.ReadsPlain(n.c) {
			return what + fmt.Sprintf("meta l4proto tcp redirect to :%d", port)
		}
		// Which ports go to the proxy depends on what the policy wants.
		opens := tls == api.PolicyTlsCheck || tls == api.PolicyTlsOpen
		var ports []string
		if opens {
			ports = append(ports, model.DecryptPorts(n.c)...)
		}
		if scan != "" {
			ports = append(ports, model.WebPorts(n.c)...)
		}
		n.line("  chain d_ways_%s {", p.Name)
		n.line("    tcp dport != { %s } accept", strings.Join(ports, ", "))
		n.line("    %s", what)
		if opens {
			n.line("    meta l4proto tcp tcp dport %s redirect to :%d", portSet(n.c), port)
		}
		if scan != "" {
			n.line("    meta l4proto tcp redirect to :%d", model.ScanPortsPlain[scan])
		}
		n.line("  }")
		return "goto d_ways_" + p.Name
	})
}

// toProxy writes what a connection of p gets on its way to the proxy. verdict
// adds how it gets there.
func (n *nft) toProxy(p api.Policy, prefix string, verdict func(what string) string) string {
	kind := "d"
	if model.Bool(p.Log) {
		kind = "D"
	}
	v := fmt.Sprintf("counter name policy_%s ", p.Name)
	v += fmt.Sprintf(`log prefix "%s %s %s" group %d snaplen 128 `, kind, p.Name, p.Action, LogGroup)
	v += setTag(n.c, p.SetTag) + fmt.Sprintf("ct mark set ct mark and 0x%08x or 0x%08x ", ^uint32(markMask), marks[model.PolicyIps(n.c, p)])
	v = verdict(v)
	if model.Str(p.AddSourceTo) == "" && model.PolicyBandwidth(n.c, p) == 0 {
		return n.guarded(p, prefix, v)
	}
	n.line("  chain %smatched_%s {", prefix, p.Name)
	n.matched(p)
	n.line("    %s", v)
	n.line("  }")
	return n.guarded(p, prefix, "goto "+prefix+"matched_"+p.Name)
}

// ownServers writes the chain that sends connections to our own servers to the
// proxy.
//
// Many of these come in through a port forward, and the policies are about the
// server behind it. So this is after the kernel changed the address, where it
// cannot be changed once more. The packets go to the proxy as they are.
func (n *nft) ownServers(zones map[string]api.Zone) {
	if !opensServers(n.c) {
		return
	}
	var pairs []pair
	for _, k := range n.pairs(zones, false) {
		if len(model.DecryptServersWalk(n.c, k.from, k.to)) > 0 {
			pairs = append(pairs, k)
		}
	}
	for _, k := range pairs {
		ps := model.DecryptServersWalk(n.c, k.from, k.to)
		for _, p := range ps {
			verdict := "accept"
			if model.PolicyTls(n.c, p) == api.PolicyTlsOwnServers {
				verdict = n.toProxy(p, "s_", func(what string) string {
					n.line("  chain s_proxy_%s {", p.Name)
					for _, f := range [][2]string{{"ipv4", "ip"}, {"ipv6", "ip6"}} {
						n.line("    meta nfproto %s meta l4proto tcp tproxy %s to :%d meta mark set meta mark or 0x%08x %saccept", f[0], f[1], model.DecryptPortServers, decrypt.Mark, what)
					}
					// Without the proxy, the connection goes on as it is.
					n.line("    accept")
					n.line("  }")
					return "goto s_proxy_" + p.Name
				})
			}
			n.line("  chain %s {", n.gate(p, "s_"))
			n.line("%s", "    "+strings.Join(marked(p.Dscp, n.match(p.Sources, p.Destinations, p.Services, n.tagged(p.Tags)+verdict)), "\n    "))
			n.line("  }")
		}
		n.line("  chain servers_%s_to_%s {", k.from, k.to)
		for _, p := range ps {
			n.line("    %sjump s_policy_%s", during(p.During), p.Name)
		}
		n.line("  }")
	}
	n.line("  chain decrypt_servers {")
	n.line("    type filter hook prerouting priority dstnat + 10; policy accept;")
	n.line(`    iifname "lo" accept`)
	// All packets that a socket of the proxy waits for: those of visitors after
	// the first, and the answers of the servers. But not those of someone who
	// tries the port of the proxy.
	n.line("    tcp dport != %d socket transparent 1 meta mark set meta mark or 0x%08x accept", model.DecryptPortServers, decrypt.Mark)
	n.line("    ct state != new accept")
	n.restrictedDecrypt()
	if ports := model.GuestInterfaces(n.c); len(ports) > 0 {
		n.line("    iifname %s jump guest_decrypt", quoted(ports))
	}
	n.exceptions("", "accept")
	for _, k := range pairs {
		n.line("    iifname %s tcp dport %s fib daddr . mark oifname %s jump servers_%s_to_%s",
			quoted(zones[k.from].Interfaces), portSet(n.c), quoted(zones[k.to].Interfaces), k.from, k.to)
	}
	n.line("  }")
}
