package render

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The firewall remembers every connection, and has room for a fixed number of them. An app
// that opens as many as it can must not take the room of everybody else.
const (
	appConnections = 10000 // that an app has open at once
	appRate        = 500   // new ones each second, after the first appBurst
	appBurst       = 5000
)

// ContainerMAC is the hardware address of a pod. It is the same each time, so other
// devices find it at once.
func ContainerMAC(pod string) string {
	h := sha256.Sum256([]byte(pod))
	return fmt.Sprintf("02:%02x:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3], h[4])
}

// appMACs are the hardware addresses of all apps. None can use another one, see
// internal/platform/fence.go, and cmd/ngfw-cni/functions.go for network cards, so they also tell which packets with IPv6 are theirs.
func appMACs(c model.Config) []string {
	var out []string
	for _, x := range model.Containers(c) {
		if !model.Bool(x.Disabled) {
			out = append(out, ContainerMAC(PodName(x.Name)))
			// Through a virtual function of a network card it is still the same app.
			for _, f := range functions(c, x) {
				out = append(out, f.MAC)
			}
		}
	}
	for _, x := range model.Machines(c) {
		if !model.Bool(x.Disabled) {
			out = append(out, model.MachineAddress(x))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// appSets writes what the rules about apps need.
func (n *nft) appSets() {
	macs := appMACs(n.c)
	if len(macs) == 0 {
		return
	}
	n.line("  set app_macs { type ether_addr; elements = { %s }; }", strings.Join(macs, ", "))
	n.line("  set app_rate { type ether_addr; flags dynamic,timeout; timeout 1m; size 4096; }")
	n.line("  set app_open { type ether_addr; flags dynamic; size 4096; }")
	if l := model.Related(n.c); len(l) > 0 {
		var pairs []string
		for _, p := range l {
			pairs = append(pairs, p[0]+" . "+p[1])
		}
		n.line("  set app_parts { type ipv4_addr . ipv4_addr; elements = { %s }; }", strings.Join(pairs, ", "))
	}
	over := fmt.Sprintf(`limit rate 1/second burst 5 packets %s`, logTo(true, "", api.EventActionDeny))
	n.line("  chain app_over {\n    %s\n    drop\n  }", over)
	n.line("  chain app_connections {")
	n.line("    type filter hook prerouting priority mangle - 6; policy accept;")
	n.line("    ether saddr != @app_macs accept")
	n.line("    ct state != new accept")
	n.line("    ct status confirmed accept")
	n.line("    update @app_rate { ether saddr limit rate over %d/second burst %d packets } goto app_over", appRate, appBurst)
	n.line("    add @app_open { ether saddr ct count over %d } goto app_over", appConnections)
	n.line("  }")
}

// onlyHere keeps everybody else away from Kubernetes, whatever the policies allow. Its own
// parts use the address too, but never through a cable.
func (n *nft) onlyHere() {
	if NeedsPlatform(n.c) {
		n.line(`    iifname != "lo" ip daddr %s drop`, PlatformAddress)
	}
}

// appsManageNothing comes after the policies and before what a zone may use. An app in the
// network of administrators is not one of them. A policy to the firewall can allow it.
func (n *nft) appsManageNothing() {
	if len(appMACs(n.c)) == 0 {
		return
	}
	own := append([]int{22, 443, model.TrustPort}, webPorts(n.c)...)
	if model.IsServer(n.c) {
		own = append(own, model.CentralServerPort(n.c))
	}
	slices.Sort(own)
	n.line("    ether saddr @app_macs tcp dport { %s } goto app_over", ports(slices.Compact(own)))
}

// appParts lets the parts of one app reach each other.
func (n *nft) appParts() {
	if len(model.Related(n.c)) > 0 {
		n.line("    ip saddr . ip daddr @app_parts accept")
	}
}
