package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func or(n *int, other int) int {
	if n == nil {
		return other
	}
	return *n
}

// tunnel writes the systemd-networkd device of a tunnel. A tunnel without a
// local address uses the one that leads to the far end, so it also works when
// the provider changes the address of the firewall.
func tunnel(i api.Interface) string {
	t := model.TunnelOf(i)
	remote, _ := netip.ParseAddr(model.Str(t.Remote))
	kind := string(i.Type)
	switch {
	case i.Type == api.InterfaceTypeGre && remote.Is6():
		kind = "ip6gre"
	case i.Type == api.InterfaceTypeIpip && remote.Is6():
		kind = "ip6tnl"
	}
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	b.WriteString(header)
	name := i.Name
	if i.Type == api.InterfaceTypeL2tp {
		// Only the session is an interface. With its name on the tunnel too,
		// networkd takes one for the other and leaves the interface alone.
		name = "l2tp-" + strconv.FormatInt(int64(model.Int(t.Id)), 36)
	}
	p("[NetDev]\nName=%s\nKind=%s", name, kind)
	ends := func() {
		p("Remote=%s", remote)
		if l := model.Str(t.Local); l != "" {
			p("Local=%s", l)
		}
		p("TTL=%d", or(t.Ttl, 64))
		p("Independent=yes")
	}
	switch i.Type {
	case api.InterfaceTypeGre, api.InterfaceTypeIpip, api.InterfaceTypeSit:
		p("\n[Tunnel]")
		ends()
		if t.Id != nil {
			p("Key=%d", *t.Id)
		}
		if remote.Is6() {
			p("EncapsulationLimit=none")
		}
		if kind == "ip6tnl" {
			p("Mode=any")
		}
	case api.InterfaceTypeVxlan:
		p("\n[VXLAN]\nVNI=%d\nDestinationPort=%d", model.Int(t.Id), or(t.Port, 4789))
		if model.IsEvpn(i) {
			// FRRouting tells the kernel where each device is.
			p("Local=%s\nTTL=%d\nIndependent=yes\nMacLearning=no", model.Str(t.Local), or(t.Ttl, 64))
		} else {
			ends()
		}
	case api.InterfaceTypeGeneve:
		p("\n[GENEVE]\nId=%d\nRemote=%s\nDestinationPort=%d\nTTL=%d", model.Int(t.Id), remote, or(t.Port, 6081), or(t.Ttl, 64))
	case api.InterfaceTypeL2tp:
		id := model.Int(t.Id)
		peer := or(t.PeerId, id)
		p("\n[L2TP]\nTunnelId=%d\nPeerTunnelId=%d\nLocal=%s\nRemote=%s", id, peer, model.Str(t.Local), remote)
		if t.Port != nil {
			p("EncapsulationType=udp\nUDPSourcePort=%d\nUDPDestinationPort=%d", *t.Port, *t.Port)
		} else {
			p("EncapsulationType=ip")
		}
		p("\n[L2TPSession]\nName=%s\nSessionId=%d\nPeerSessionId=%d", i.Name, or(t.SessionId, id), or(t.PeerSessionId, peer))
	}
	return b.String()
}

// tunnelMtu is the size of packets for tunnels where Linux would not leave room
// for the headers around them, so that every packet went out in two pieces.
func tunnelMtu(c model.Config, i api.Interface) int {
	if i.Type != api.InterfaceTypeVxlan && i.Type != api.InterfaceTypeGeneve {
		return 0
	}
	if model.IsEvpn(i) {
		return evpnMtu(c, i)
	}
	mtu := 1450
	remote, err := netip.ParseAddr(model.Str(model.TunnelOf(i).Remote))
	if err != nil {
		return mtu
	}
	if remote.Is6() {
		mtu = 1430
	}
	// A far end in a network of our own is not behind the PPPoE connection.
	if model.GatewayInterface(c, remote) == "" && slices.ContainsFunc(c.Interfaces, func(o api.Interface) bool { return o.Type == api.InterfaceTypePppoe }) {
		mtu -= 8
	}
	return mtu
}

// tunnelInput lets the packets of tunnels in, only from the far end.
func tunnelInput(c model.Config) []string {
	var out []string
	for _, i := range c.Interfaces {
		switch i.Type {
		case api.InterfaceTypeDslite, api.InterfaceTypeMapE:
			// The tunnel itself takes packets only from its far end.
			out = append(out, "meta nfproto ipv6 meta l4proto 4 accept")
		case api.InterfaceTypeN6rd:
			// Other customers send straight to us. The tunnel checks that their
			// two addresses belong together.
			out = append(out, "meta nfproto ipv4 meta l4proto 41 accept")
		}
		if !model.IsTunnel(i.Type) {
			continue
		}
		t := model.TunnelOf(i)
		remote, err := netip.ParseAddr(model.Str(t.Remote))
		if err != nil {
			continue
		}
		ip := "ip6 saddr "
		if remote.Is4() {
			ip = "ip saddr "
		}
		m := ip + remote.String() + " "
		switch i.Type {
		case api.InterfaceTypeGre:
			m += "meta l4proto gre"
		case api.InterfaceTypeIpip:
			if remote.Is4() {
				m += "meta l4proto 4"
			} else {
				m += "meta l4proto { 4, 41 }"
			}
		case api.InterfaceTypeSit:
			m += "meta l4proto 41"
		case api.InterfaceTypeVxlan:
			m += fmt.Sprintf("udp dport %d", or(t.Port, 4789))
		case api.InterfaceTypeGeneve:
			m += fmt.Sprintf("udp dport %d", or(t.Port, 6081))
		case api.InterfaceTypeL2tp:
			if t.Port != nil {
				m += fmt.Sprintf("udp dport %d", *t.Port)
			} else {
				m += "meta l4proto 115"
			}
		}
		out = append(out, m+" accept")
	}
	return out
}
