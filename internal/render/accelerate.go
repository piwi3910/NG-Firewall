package render

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

const (
	AccelerateUnit   = "kvguard-accelerate.service"
	AccelerateFile   = GeneratedDir + "/accelerate.json"
	AccelerateSocket = "/run/kvguard-accelerate/control.sock"

	acceleratedChain = "accelerated_sites"
)

var (
	tagged   = fmt.Sprintf("meta l4proto tcp ip dscp %d ", accelerate.Tag)
	tagged6  = fmt.Sprintf("meta l4proto tcp ip6 dscp %d ", accelerate.Tag)
	lineSide = fmt.Sprintf("meta mark and %#x != 0 ", accelerate.MarkLine)
)

func init() {
	features = append(features, acceleration)
	inputRules = append(inputRules, accelerateInput)
	objectUsers = append(objectUsers, func(c model.Config) []string { return model.List(model.Acceleration(c).ExceptAddresses) })
}

// acceleration runs the proxy while the configuration asks for it.
func acceleration(r *Rendered, c model.Config, _ objects.Contents) {
	if !model.Accelerates(c) {
		return
	}
	s := accelerate.Settings{Interface: model.AccelerationInterface, Compress: !model.Bool(model.Acceleration(c).Uncompressed), WayMask: pathMask, WayBack: returnFlag}
	for _, l := range model.Overlay(c) {
		for _, p := range l.Peers {
			s.Peers = append(s.Peers, accelerate.Peer{Site: p.Site.Name, Tunnel: l.Name, Mark: TunnelMark(c, l.Name), Own: l.Address.String(), Address: p.Address.String()})
		}
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	r.Files[AccelerateFile] = File{Content: string(b) + "\n", Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: AccelerateUnit, Files: []string{AccelerateFile}, Reload: true, Leader: true})
}

func accelerateInput(c model.Config) []string {
	if !model.Accelerates(c) {
		return nil
	}
	links := quoted(linkNames(c, func(model.OverlayLink) bool { return true }))
	return []string{
		fmt.Sprintf("iifname %s meta mark and %#x != 0 accept", links, accelerate.MarkOut),
		fmt.Sprintf("iifname %s ip6 saddr %s udp dport %d accept", links, model.SdwanPrefix, accelerate.HelloPort),
	}
}

// notAccelerated keeps connections through the proxy out of the flow table,
// which looks up the way of both directions with the same mark.
func notAccelerated(c model.Config) string {
	if !model.Accelerates(c) {
		return ""
	}
	return fmt.Sprintf("ct mark and %#x == 0 ", accelerate.MarkIn|accelerate.MarkOut)
}

// accelerate writes the chains that send connections to and from other sites
// through the proxy.
//
// Here a new connection that would leave through a tunnel to a site which can
// take part is routed to the plain side of the proxy instead. It passes the
// forward chain on its way there, so the policies decide as usual. The line side
// then opens the connection to the other site, with the same addresses. There,
// its proxy takes the connection, and what comes out of its plain side passes
// the policies of that firewall as if it came out of the tunnel.
func (n *nft) accelerate() {
	links := quoted(linkNames(n.c, func(model.OverlayLink) bool { return true }))
	if links == "{  }" {
		return
	}
	if !model.Accelerates(n.c) {
		// The other firewall notices within seconds that nobody takes these any
		// more. Until then they must not reach a server, which could not
		// understand them.
		n.line("  chain not_accelerated {")
		n.line("    type filter hook prerouting priority mangle + 5; policy accept;")
		for _, t := range []string{tagged, tagged6} {
			n.line("    iifname %s %sdrop", links, t)
		}
		n.line("  }")
		return
	}
	n.line("  chain line_zone_in {")
	n.line("    type filter hook prerouting priority raw; policy accept;")
	for _, t := range []string{tagged, tagged6, "meta l4proto tcp socket transparent 1 "} {
		n.line("    iifname %s %sct zone set %d", links, t, accelerate.Zone)
	}
	n.line("  }")
	n.line("  chain line_zone_out {")
	n.line("    type filter hook output priority raw; policy accept;")
	n.line("    %sct zone set %d", lineSide, accelerate.Zone)
	n.line("  }")

	n.chain(n.accelerated(n.steer))
	a := model.Acceleration(n.c)
	n.line("  chain accelerate_new {")
	for _, o := range model.List(a.ExceptAddresses) {
		for _, side := range []string{"saddr", "daddr"} {
			n.line("    ip %s @%s return", side, setName(true, o))
			n.line("    ip6 %s @%s return", side, setName(false, o))
		}
	}
	if l := model.List(a.ExceptServices); len(l) > 0 {
		for _, s := range n.services(l) {
			n.line("    %sreturn", s)
		}
	}
	for _, s := range n.services(model.List(a.Services)) {
		n.line("    %sgoto %s", s, acceleratedChain)
	}
	n.line("  }")
	n.line("  chain accelerate {")
	// After the way out is chosen, because it depends on that.
	n.line("    type filter hook prerouting priority mangle + 5; policy accept;")
	n.line("    iifname %s meta l4proto tcp socket transparent 1 meta mark set meta mark or %#x accept", links, accelerate.MarkOut)
	for i, t := range []string{tagged, tagged6} {
		family := [][2]string{{"ip", "127.0.0.1"}, {"ip6", "[::1]"}}[i]
		n.line("    iifname %s %stproxy %s to %s:%d meta mark set meta mark or %#x accept", links, t, family[0], family[1], accelerate.LinePort, accelerate.MarkOut)
		n.line("    iifname %s %sdrop", links, t) // the proxy is not there
	}
	n.line(`    iifname "%s" ct state new ct direction original ct mark set ct mark or %#x`, model.AccelerationInterface, accelerate.MarkOut)
	n.line("    ct state new ct direction original tcp flags & (syn | ack) == syn fib daddr type unicast jump accelerate_new")
	n.line("    ct direction original ct mark and %#x != 0 meta mark set meta mark or %#x", accelerate.MarkIn, accelerate.MarkIn)
	n.line("    ct direction reply ct mark and %#x != 0 meta mark set meta mark or %#x", accelerate.MarkOut, accelerate.MarkIn)
	n.line("  }")
}

// accelerated writes the chain that picks new connections for the proxy, as
// long as the firewall at the other end of their tunnel can take them.
func (n *nft) accelerated(s Steering) ruleChain {
	c := ruleChain{name: acceleratedChain}
	verdict := fmt.Sprintf("ct mark set ct mark or %#x", accelerate.MarkIn)
	var hubs []string
	for _, l := range model.Overlay(n.c) {
		for _, p := range l.Peers {
			if !slices.Contains(s.Accelerated, p.Site.Name) {
				continue
			}
			if l.Hub > 0 {
				hubs = append(hubs, l.Name)
				continue
			}
			nets := map[string][]string{}
			for _, x := range model.Prefixes(p.Site.Networks) {
				ip := "ip"
				if x.Addr().Is6() {
					ip = "ip6"
				}
				nets[ip] = append(nets[ip], x.String())
			}
			for _, ip := range []string{"ip", "ip6"} {
				if len(nets[ip]) > 0 {
					c.rules = append(c.rules, fmt.Sprintf(`%s daddr { %s } fib daddr . mark oifname "%s" %s`, ip, strings.Join(nets[ip], ", "), l.Name, verdict))
				}
			}
		}
	}
	if len(hubs) > 0 {
		c.rules = append(c.rules, fmt.Sprintf("fib daddr . mark oifname %s %s", quoted(hubs), verdict))
	}
	return c
}
