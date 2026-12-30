package model

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// EVPN connects vxlan interfaces of many sites. BGP tells where each network
// and device is. An interface in a bridge stretches that network, one that is
// itself in a VRF routes between the sites of the VRF.

// IsEvpn reports whether BGP finds the far ends of i.
func IsEvpn(i api.Interface) bool {
	return i.Type == api.InterfaceTypeVxlan && Bool(TunnelOf(i).Evpn)
}

// EvpnInterfaces lists the interfaces that use EVPN.
func EvpnInterfaces(c Config) []api.Interface {
	return slices.DeleteFunc(slices.Clone(c.Interfaces), func(i api.Interface) bool { return !IsEvpn(i) })
}

// EvpnRoutes returns the VRF whose sites i connects by routing, or nothing.
func EvpnRoutes(c Config, i api.Interface) string {
	if !IsEvpn(i) {
		return ""
	}
	return VrfOf(c)[i.Name]
}

// EvpnOfVrf returns the interface that connects a VRF to other sites.
func EvpnOfVrf(c Config, vrf string) (api.Interface, bool) {
	for _, i := range c.Interfaces {
		if vrf != "" && EvpnRoutes(c, i) == vrf {
			return i, true
		}
	}
	return api.Interface{}, false
}

// EvpnDevice names the vxlan device below an interface that routes. Linux needs
// a bridge on top of it, and that has the name of the interface.
func EvpnDevice(i api.Interface) string {
	return "evpn-" + strconv.Itoa(Int(TunnelOf(i).Id))
}

// EvpnNeighbors lists the BGP neighbors that exchange EVPN routes.
func EvpnNeighbors(c Config) []api.BgpNeighbor {
	return slices.DeleteFunc(slices.Clone(List(RoutingTables(c)[0].Bgp.Neighbors)), func(n api.BgpNeighbor) bool { return !Bool(n.Evpn) })
}

// EvpnCarrier returns the interface that has the local address of i.
func EvpnCarrier(c Config, i api.Interface) (api.Interface, bool) {
	local, err := netip.ParseAddr(Str(TunnelOf(i).Local))
	vrfOf := VrfOf(c)
	for _, o := range c.Interfaces {
		for _, a := range List(o.Addresses) {
			if p, perr := netip.ParsePrefix(a); err == nil && perr == nil && p.Addr() == local && vrfOf[o.Name] == "" {
				return o, true
			}
		}
	}
	return api.Interface{}, false
}

var routeTargetRE = regexp.MustCompile(`^([0-9]{1,10}|[0-9]{1,3}(\.[0-9]{1,3}){3}):[0-9]{1,10}$`)

// routeTarget reports whether s is a number of two bytes and one of four, or
// the other way round. An address counts as four bytes.
func routeTarget(s string) bool {
	if !routeTargetRE.MatchString(s) {
		return false
	}
	a, b, _ := strings.Cut(s, ":")
	n, err := strconv.ParseUint(b, 10, 32)
	if err != nil {
		return false
	}
	if strings.Contains(a, ".") {
		ip, err := netip.ParseAddr(a)
		return err == nil && ip.Is4() && n < 1<<16
	}
	as, err := strconv.ParseUint(a, 10, 32)
	return err == nil && as > 0 && (as < 1<<16 || n < 1<<16)
}

func (v *checker) evpn() {
	_, addrs := named(v)
	bridgeOf := map[string]string{}
	for _, i := range v.c.Interfaces {
		for _, m := range List(i.Members) {
			bridgeOf[m] = i.Name
		}
	}
	vrfOf := VrfOf(v.c)
	all := EvpnInterfaces(v.c)
	inBridge, inVrf, numbers := map[string]string{}, map[string]string{}, map[int]string{}
	for _, i := range v.c.Interfaces {
		t := TunnelOf(i)
		p := func(f string) []string { return at("interfaces", i.Name, "tunnel", f) }
		if !IsEvpn(i) {
			if IsTunnel(i.Type) {
				if Bool(t.Evpn) {
					v.add(p("evpn"), "Only vxlan interfaces can use EVPN")
				} else if len(List(t.FarEnds)) > 0 {
					v.add(p("farEnds"), "Only vxlan interfaces with evpn have a list of far ends. Set remote")
				} else if Str(t.RouteTarget) != "" {
					v.add(p("routeTarget"), "Only vxlan interfaces with evpn have a route target")
				}
			}
			if i.Type == api.InterfaceTypeVxlan && len(all) > 0 && bridgeOf[i.Name] != "" {
				// FRRouting takes every vxlan device in a bridge as its own.
				v.add(p("evpn"), "%s cannot be in a bridge while other vxlan interfaces use EVPN. Turn on evpn here too, or use another type of tunnel", i.Name)
			}
			continue
		}
		if Str(t.Remote) != "" {
			v.add(p("remote"), "With evpn, BGP finds the far ends. Remove the address")
		}
		if t.PeerId != nil || t.SessionId != nil || t.PeerSessionId != nil {
			v.add(p("id"), "Only l2tp tunnels have a peer-id and session numbers")
		}
		id := Int(t.Id)
		if id < 1 || id > 1<<24-1 {
			v.add(p("id"), "Set the network number, between 1 and 16777215")
		} else if o := numbers[id]; o != "" {
			v.add(p("id"), "%s already has network number %d", o, id)
		}
		for _, o := range v.c.Interfaces {
			if o.Type == api.InterfaceTypeVxlan && !IsEvpn(o) && Int(TunnelOf(o).Id) == id {
				v.add(p("id"), "%s already has network number %d", o.Name, id)
			}
			if o.Name == EvpnDevice(i) {
				v.add(at("interfaces", o.Name), "The firewall uses this name for a part of %s. Choose another", i.Name)
			}
		}
		numbers[id] = i.Name
		v.between(p("port"), t.Port, 1, 65535)
		v.between(p("ttl"), t.Ttl, 1, 255)
		if !v4(Str(t.Local)) {
			v.add(p("local"), "Set the IPv4 address of this firewall that the other sites reach")
		} else if _, ok := EvpnCarrier(v.c, i); !ok {
			v.add(p("local"), "%s is not a fixed address of an interface in the main routing table", *t.Local)
		}
		if s := Str(t.RouteTarget); s != "" && !routeTarget(s) {
			v.add(p("routeTarget"), "%q is not a route target, such as 65001:100", s)
		}
		refs(v, addrs, "address object", List(t.FarEnds), p("farEnds"))
		if i.Mode != api.InterfaceModeNone {
			v.add(at("interfaces", i.Name, "mode"), "Set the mode to none. The bridge has the address of a stretched network")
		}
		br, vrf := bridgeOf[i.Name], vrfOf[i.Name]
		switch {
		case br == "" && vrf == "":
			v.add(p("evpn"), "Add %s to a bridge to stretch its network, or to a VRF to route between its sites", i.Name)
		case br != "" && inBridge[br] != "":
			v.add(at("interfaces", br, "members"), "%s and %s both use EVPN. A bridge can have one such network", inBridge[br], i.Name)
		case br != "":
			inBridge[br] = i.Name
		case inVrf[vrf] != "":
			v.add(at("vrfs", vrf, "interfaces"), "%s and %s both use EVPN. One connects all sites. To stretch a network, put the interface in a bridge", inVrf[vrf], i.Name)
		default:
			inVrf[vrf] = i.Name
		}
	}
	tables := RoutingTables(v.c)
	for _, t := range tables[1:] {
		if inVrf[t.Vrf] != "" && !t.HasBgp() {
			v.add(at("vrfs", t.Vrf, "routing", "bgp", "as"), "Set the autonomous system number, because BGP tells the other sites about the networks here. Announce them with redistribute or network")
		}
		for _, n := range List(t.Bgp.Neighbors) {
			if Bool(n.Evpn) {
				v.add(at("vrfs", t.Vrf, "routing", "bgp", "neighbors", n.Address, "evpn"), "EVPN neighbors belong to the main routing table. They carry the routes of all VRFs")
			}
		}
	}
	if len(all) == 0 {
		return
	}
	neighbors := EvpnNeighbors(v.c)
	if len(neighbors) == 0 {
		v.add(at("routing", "bgp", "neighbors"), "%s needs a BGP neighbor with evpn, which tells where the other sites are", all[0].Name)
	} else if !slices.ContainsFunc(neighbors, func(n api.BgpNeighbor) bool { return v4(n.Address) }) {
		for _, i := range all {
			if len(List(i.Tunnel.FarEnds)) == 0 {
				v.add(at("interfaces", i.Name, "tunnel", "farEnds"), "Name the far ends, because no neighbor with evpn has an IPv4 address")
			}
		}
	}
	if Clustered(v.c) {
		// Both members have the bridge, and packets could go round through the other sites.
		v.add(at("interfaces", all[0].Name, "tunnel", "evpn"), "EVPN does not work in a cluster yet. Remove it, or the second member")
	}
}
