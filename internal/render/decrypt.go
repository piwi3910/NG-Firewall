package render

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/decrypt"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

const (
	DecryptUnit   = "ngfw-decrypt.service"
	DecryptFile   = GeneratedDir + "/decrypt.json"
	DecryptSocket = "/run/ngfw-decrypt/control.sock"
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
		return model.List(c.Decryption.ExceptAddresses)
	})
}

// decryption runs the proxy while a policy needs it.
func decryption(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.Decrypts(c) {
		return
	}
	d := *c.Decryption
	s := decrypt.Settings{
		Detect: model.DecryptPortDetect, Block: model.DecryptPortBlock, Clear: model.DecryptPortClear,
		DetectMark: marks[api.IpsModeDetect], BlockMark: marks[api.IpsModeBlock],
		ExceptHosts: model.List(d.ExceptHosts), DecryptAll: model.Bool(d.DecryptAll),
		StopOnFailure: d.OnFailure != nil && *d.OnFailure == api.DecryptionOnFailureDeny,
	}
	if len(paths(c)) > 0 {
		s.WayMask, s.WayBack = pathMask, returnFlag
	}
	if len(model.List(c.Tags)) > 0 {
		s.TagMask = model.TagMask
	}
	if model.IdentifiesApps(c) {
		s.Apps = model.OwnApps(c)
	}
	labels := model.DecryptLabels(c)
	for _, p := range c.Policies {
		label, ok := labels[p.Name]
		if !ok {
			continue
		}
		x := decrypt.Policy{Label: label, Name: p.Name, Apps: model.List(p.Apps), Action: p.Action, Mark: marks[model.PolicyIps(c, p)],
			Decrypt: model.PolicyDecrypts(c, p), Log: model.Bool(p.Log)}
		if t, ok := model.Tag(c, model.Str(p.SetTag)); ok {
			x.Tag = uint32(t.Number)
		}
		if model.Str(p.AddSourceTo) != "" {
			x.Learn4, x.Learn6 = Table+" "+LearnSet(true, p.Name), Table+" "+LearnSet(false, p.Name)
		}
		s.Policies = append(s.Policies, x)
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
	return []string{fmt.Sprintf("ct status dnat ct mark and 0x%08x != 0 tcp dport { %d, %d } accept", markMode, model.DecryptPortDetect, model.DecryptPortBlock)}
}

func portSet(c model.Config) string { return "{ " + strings.Join(model.DecryptPorts(c), ", ") + " }" }

// exceptions writes a rule for each address object that is never decrypted.
func (n *nft) exceptions(match, verdict string) {
	for _, o := range model.List(n.c.Decryption.ExceptAddresses) {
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
			return p.From == k.from && p.To == k.to && model.PolicyDecrypts(n.c, p)
		}) {
			pairs = append(pairs, k)
		}
	}
	n.line("  chain decrypt {")
	// After the port forwards: who comes in through one does not know our
	// certificate. The kernel skips this chain for them.
	n.line("    type nat hook prerouting priority dstnat + 5; policy accept;")
	if ports := model.GuestInterfaces(n.c); len(ports) > 0 {
		n.line("    iifname %s jump guest_decrypt", quoted(ports))
	}
	n.exceptions("", "accept")
	for _, k := range pairs {
		n.line("    iifname %s tcp dport %s fib daddr . mark oifname %s jump decrypt_%s_to_%s",
			quoted(zones[k.from].Interfaces), portSet(n.c), quoted(zones[k.to].Interfaces), k.from, k.to)
	}
	n.line("  }")
	labels := model.DecryptLabels(n.c)
	for _, k := range pairs {
		ps, byApp := model.DecryptWalk(n.c, k.from, k.to)
		var byAppBefore []string // rules for connections that an earlier policy decrypts for some apps
		if byApp {
			for _, p := range ps {
				if len(model.List(p.Apps)) > 0 && model.PolicyDecrypts(n.c, p) {
					byAppBefore = append(byAppBefore, fmt.Sprintf("ct label %d goto decrypt_by_app", labels[p.Name]))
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
				if model.PolicyDecrypts(n.c, p) {
					n.line("    goto decrypt_by_app")
				} else {
					n.line("    %s", strings.Join(append(byAppBefore, "accept"), "\n    "))
				}
				n.line("  }")
			case model.PolicyDecrypts(n.c, p):
				verdict = n.redirect(p)
			}
			n.line("  chain %s {", n.gate(p, "d_"))
			n.line("%s", "    "+strings.Join(marked(p.Dscp, n.match(p.Sources, p.Destinations, p.Services, n.tagged(p.Tags)+verdict)), "\n    "))
			n.line("  }")
		}
	}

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

// redirect writes how a connection of p gets to the proxy. The proxy reports
// what it did, so a policy that logs waits for that.
func (n *nft) redirect(p api.Policy) string {
	mode := model.PolicyIps(n.c, p)
	kind := "d"
	if model.Bool(p.Log) {
		kind = "D"
	}
	v := fmt.Sprintf("counter name policy_%s ", p.Name)
	v += fmt.Sprintf(`log prefix "%s %s %s" group %d snaplen 128 `, kind, p.Name, p.Action, LogGroup)
	v += setTag(n.c, p.SetTag) + fmt.Sprintf("ct mark set ct mark and 0x%08x or 0x%08x ", ^uint32(markMask), marks[mode])
	if model.Str(p.AddSourceTo) == "" && model.PolicyBandwidth(n.c, p) == 0 {
		return v + fmt.Sprintf("meta l4proto tcp redirect to :%d", decryptPorts[mode])
	}
	n.line("  chain d_matched_%s {", p.Name)
	n.matched(p)
	n.line("    %smeta l4proto tcp redirect to :%d", v, decryptPorts[mode])
	n.line("  }")
	return "goto d_matched_" + p.Name
}
