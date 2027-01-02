package render

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// modem runs the service that knows modems, for internal/mobile.
func modem(r *Rendered, c model.Config, _ objects.Contents) {
	if slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return i.Type == api.InterfaceTypeMobile && !model.InterfaceOff(c, i.Name) }) {
		r.Units = append(r.Units, Unit{Name: "ModemManager.service"})
	}
}

// mobileSix gives IPv6 traffic over a mobile connection the address of this
// firewall (nat), because the network of the devices belongs to another
// provider. A connection from before the change would keep its old address and
// get no answers, so it ends and the device starts a new one.
func (n *nft) mobileSix(nat bool) {
	var l []string
	for _, i := range n.c.Interfaces {
		if i.Type == api.InterfaceTypeMobile {
			l = append(l, i.Name)
		}
	}
	if len(l) == 0 {
		return
	}
	if nat {
		n.line("    oifname %s meta nfproto ipv6 masquerade", quoted(l))
		return
	}
	stale := "    oifname " + quoted(l) + " meta nfproto ipv6 ct state established ct direction original ct status & snat != snat "
	n.line("%smeta l4proto tcp reject with tcp reset", stale)
	n.line("%sreject", stale)
}
