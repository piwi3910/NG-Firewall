package model

import (
	"net/netip"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// IPv6Mode says how i gets its IPv6 address. Configurations from before this
// setting have none, and mean what the other settings meant then.
func IPv6Mode(i api.Interface) api.InterfaceIpv6Mode {
	_, six := addressKinds(i)
	switch {
	case i.Ipv6Mode != nil && *i.Ipv6Mode != "":
		return *i.Ipv6Mode
	case i.Mode == api.InterfaceModeDhcp || i.RequestPrefix != nil:
		return api.InterfaceIpv6ModeAuto
	case Str(i.PrefixFrom) != "":
		return api.InterfaceIpv6ModePrefix
	case six:
		return api.InterfaceIpv6ModeStatic
	case i.Mode == api.InterfaceModeNone && !DialsUp(i.Type):
		return api.InterfaceIpv6ModeOff
	}
	return api.InterfaceIpv6ModeLinkLocal
}

// SetsIPv6 reports whether i has a setting of its own for IPv6.
func SetsIPv6(i api.Interface) bool { return i.Ipv6Mode != nil && *i.Ipv6Mode != "" }

// LearnsIPv6 reports whether a router or server on the network gives i its
// IPv6 address.
func LearnsIPv6(i api.Interface) bool {
	return slices.Contains([]api.InterfaceIpv6Mode{api.InterfaceIpv6ModeAuto, api.InterfaceIpv6ModeSlaac, api.InterfaceIpv6ModeDhcpv6}, IPv6Mode(i))
}

// AsksDHCPv6 reports whether i talks to a DHCPv6 server.
func AsksDHCPv6(i api.Interface) bool {
	m := IPv6Mode(i)
	return i.RequestPrefix != nil || m == api.InterfaceIpv6ModeAuto || m == api.InterfaceIpv6ModeDhcpv6
}

// FromProvider reports whether i gets an address and a gateway from outside.
func FromProvider(i api.Interface) bool {
	return DialsUp(i.Type) || i.Mode == api.InterfaceModeDhcp || SetsIPv6(i) && LearnsIPv6(i)
}

// FindsRouter reports whether i learns its next router for all it carries.
func FindsRouter(i api.Interface) bool {
	return i.Mode == api.InterfaceModeDhcp || i.Mode == api.InterfaceModeNone && LearnsIPv6(i)
}

// Unaddressed reports whether i has no address that others can reach.
func Unaddressed(i api.Interface) bool {
	m := IPv6Mode(i)
	return i.Mode == api.InterfaceModeNone && !DialsUp(i.Type) && (m == api.InterfaceIpv6ModeOff || m == api.InterfaceIpv6ModeLinkLocal)
}

// Bare reports whether i can be a part of something else, which has the address.
func Bare(i api.Interface) bool {
	return i.Mode == api.InterfaceModeNone && IPv6Mode(i) == api.InterfaceIpv6ModeOff
}

// addressKinds says whether i has fixed addresses of each kind.
func addressKinds(i api.Interface) (four, six bool) {
	for _, a := range List(i.Addresses) {
		if p, err := netip.ParsePrefix(a); err == nil {
			four, six = four || p.Addr().Is4(), six || p.Addr().Is6()
		}
	}
	return
}

// more reports whether i gets its IPv4 address with DHCP and all its fixed ones
// only stand next to that one. They have /32, so that they bring no network.
func more(i api.Interface) bool {
	return i.Mode == api.InterfaceModeDhcp && !slices.ContainsFunc(List(i.Addresses), func(a string) bool {
		p, err := netip.ParsePrefix(a)
		return err == nil && p.Addr().Is4() && p.Bits() < 32
	})
}

const needsStatic = "IPv4 addresses need the mode static. With dhcp there can only be more of them, with /32"

// addressing checks the two modes of i against its addresses.
func (v *checker) addressing(i api.Interface) {
	p := func(f string) []string { return at("interfaces", i.Name, f) }
	four, six := addressKinds(i)
	switch i.Mode {
	case api.InterfaceModeStatic, api.InterfaceModeDhcp, api.InterfaceModeNone:
	default:
		v.add(p("mode"), "%q is not a mode", i.Mode)
	}
	if !SetsIPv6(i) {
		if i.Mode != api.InterfaceModeStatic && four && !more(i) {
			v.add(p("addresses"), needsStatic)
		} else if i.Mode != api.InterfaceModeStatic && len(List(i.Addresses)) > 0 && (six || !four) {
			v.add(p("addresses"), "Set how the interface gets its IPv6 address (ipv6-mode), such as static")
		} else if i.Mode == api.InterfaceModeStatic && len(List(i.Addresses)) == 0 && !DialsUp(i.Type) && Str(i.PrefixFrom) == "" {
			v.add(p("addresses"), "Add an address, or set the mode to dhcp or none")
		}
		return
	}
	if i.Mode == api.InterfaceModeStatic && !four && !DialsUp(i.Type) {
		v.add(p("addresses"), "Add an IPv4 address, or set the mode for IPv4 to dhcp or none")
	}
	if i.Mode != api.InterfaceModeStatic && four && !more(i) {
		v.add(p("addresses"), needsStatic)
	}
	m := *i.Ipv6Mode
	switch m {
	case api.InterfaceIpv6ModeStatic:
		if !six {
			v.add(p("addresses"), "Add an IPv6 address, or choose another way for IPv6")
		}
	case api.InterfaceIpv6ModeOff, api.InterfaceIpv6ModeLinkLocal:
		if six {
			v.add(p("addresses"), "IPv6 addresses need another ipv6-mode, such as static")
		}
	case api.InterfaceIpv6ModePrefix:
		if Str(i.PrefixFrom) == "" {
			v.add(p("prefixFrom"), "Choose the interface to take the prefix from")
		}
	case api.InterfaceIpv6ModeAuto, api.InterfaceIpv6ModeSlaac, api.InterfaceIpv6ModeDhcpv6:
	default:
		v.add(p("ipv6Mode"), "%q is not a way to get an IPv6 address", m)
		return
	}
	if m != api.InterfaceIpv6ModePrefix && Str(i.PrefixFrom) != "" {
		v.add(p("prefixFrom"), "Set ipv6-mode to prefix to use a part of the prefix")
	}
	switch {
	case CarriesEthernet(i.Type):
	case i.Type == api.InterfaceTypeMobile || i.Type == api.InterfaceTypeTailscale || i.Type == api.InterfaceTypeCloudflared || OpenvpnClientOf(i) || ByCarrier(i.Type):
		v.add(p("ipv6Mode"), "This type of interface decides about IPv6 itself. Leave this empty")
	case i.Type == api.InterfaceTypePppoe:
		if m == api.InterfaceIpv6ModePrefix {
			v.add(p("ipv6Mode"), "The internet connection asks for a prefix itself. Use this at the inside interfaces")
		} else if m == api.InterfaceIpv6ModeStatic && len(List(Cluster(v.c).Members)) > 1 {
			v.add(p("ipv6Mode"), "A fixed IPv6 address on PPPoE does not work in a cluster yet")
		}
	case m == api.InterfaceIpv6ModeLinkLocal || LearnsIPv6(i):
		v.add(p("ipv6Mode"), "This type of tunnel has a fixed IPv6 address, a part of a prefix, or none")
	}
}
