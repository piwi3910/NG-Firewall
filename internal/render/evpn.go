package render

import (
	"fmt"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// evpnPort makes the bridge leave to FRRouting where devices of other sites
// are, and answers questions for their addresses here.
const evpnPort = "\n[Bridge]\nLearning=no\nNeighborSuppression=yes\n"

// evpn adds the devices of the interfaces that route between the sites of a
// VRF: a bridge with the name of the interface and the vxlan device in it.
func evpn(r *Rendered, c model.Config, _ objects.Contents) {
	for _, i := range c.Interfaces {
		if model.EvpnRoutes(c, i) == "" {
			continue
		}
		base := NetworkDir + "/" + FilePrefix
		r.Files[base+i.Name+".netdev"] = File{Content: fmt.Sprintf("%s[NetDev]\nName=%s\nKind=bridge\n", header, i.Name), Mode: 0o644}
		below := i
		below.Name = model.EvpnDevice(i)
		r.Files[base+below.Name+".netdev"] = File{Content: tunnel(below), Mode: 0o644}
		mtu := evpnMtu(c, i)
		if i.Mtu != nil {
			mtu = *i.Mtu
		}
		r.Files[base+below.Name+".network"] = File{Content: fmt.Sprintf("%s[Match]\nName=%s\n\n[Link]\nRequiredForOnline=no\nMTUBytes=%d\n\n[Network]\nLinkLocalAddressing=no\nLLDP=no\nConfigureWithoutCarrier=yes\nBridge=%s\n%s",
			header, below.Name, mtu, i.Name, evpnPort), Mode: 0o644}
	}
}

// evpnMtu leaves room for the headers on the interface that carries the tunnel.
func evpnMtu(c model.Config, i api.Interface) int {
	mtu := 1500
	if o, ok := model.EvpnCarrier(c, i); ok {
		switch m := tunnelMtu(c, o); {
		case model.Tunnel(o.Type):
			mtu = TunnelMTU(c, o)
		case o.Mtu != nil:
			mtu = *o.Mtu
		case m > 0:
			mtu = m
		case model.IsTunnel(o.Type):
			mtu = 1400
		}
	}
	return max(mtu-50, 1280)
}

// evpn exchanges the routes of EVPN. The main table has the neighbors and the
// stretched networks, a VRF announces its own networks.
func (f *frrText) evpn(t model.RoutingIn, routed api.Interface) {
	target := func(i api.Interface, indent string) {
		if s := model.Str(model.TunnelOf(i).RouteTarget); s != "" {
			f.line("%[1]sroute-target import %[2]s\n%[1]sroute-target export %[2]s", indent, s)
		}
	}
	if t.Vrf != "" {
		if routed.Name != "" {
			f.line(" address-family l2vpn evpn\n  advertise ipv4 unicast\n  advertise ipv6 unicast")
			target(routed, "  ")
			f.line(" exit-address-family")
		}
		return
	}
	neighbors := bgpNeighbors(model.EvpnNeighbors(f.c))
	if len(neighbors) == 0 {
		return
	}
	f.line(" address-family l2vpn evpn")
	for _, n := range neighbors {
		f.line("  neighbor %s activate", n.Address)
		if model.Bool(n.RouteReflectorClient) {
			f.line("  neighbor %s route-reflector-client", n.Address)
		}
	}
	all := model.EvpnInterfaces(f.c)
	if len(all) > 0 {
		// Also where the firewall itself is, or others flood what they send to it.
		f.line("  advertise-all-vni\n  advertise-svi-ip")
	}
	for _, i := range all {
		if model.Str(i.Tunnel.RouteTarget) != "" && model.EvpnRoutes(f.c, i) == "" {
			f.line("  vni %d", model.Int(i.Tunnel.Id))
			target(i, "   ")
			f.line("  exit-vni")
		}
	}
	f.line(" exit-address-family")
}

func evpnObjects(c model.Config) []string {
	var out []string
	for _, i := range model.EvpnInterfaces(c) {
		out = append(out, model.List(i.Tunnel.FarEnds)...)
	}
	return out
}

// evpnInput lets tunnel packets in from the far ends. The packets do not say
// who sent them, so whoever may send can pose as any device on the network.
func evpnInput(c model.Config) []string {
	var out []string
	for _, i := range model.EvpnInterfaces(c) {
		t := i.Tunnel
		var from []string
		for _, o := range model.List(t.FarEnds) {
			from = append(from, "@"+setName(true, o))
		}
		if len(from) == 0 {
			for _, n := range model.EvpnNeighbors(c) {
				if isV4(n.Address) && !model.Bool(n.Disabled) {
					from = append(from, n.Address)
				}
			}
		}
		for _, f := range from {
			out = append(out, fmt.Sprintf("ip saddr %s ip daddr %s udp dport %d accept", f, model.Str(t.Local), or(t.Port, 4789)))
		}
	}
	return out
}
