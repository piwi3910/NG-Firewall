package model

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"slices"
	"strconv"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// CarriesEthernet reports whether interfaces of type t carry Ethernet frames.
// All others are point-to-point and carry only IP packets.
func CarriesEthernet(t api.InterfaceType) bool {
	return slices.Contains([]api.InterfaceType{api.InterfaceTypeEthernet, api.InterfaceTypeVlan, api.InterfaceTypeBridge, api.InterfaceTypeBond, api.InterfaceTypeWifi, api.InterfaceTypeVxlan, api.InterfaceTypeGeneve, api.InterfaceTypeL2tp}, t)
}

// IsTunnel reports whether interfaces of type t have tunnel settings.
func IsTunnel(t api.InterfaceType) bool {
	return slices.Contains([]api.InterfaceType{api.InterfaceTypeGre, api.InterfaceTypeIpip, api.InterfaceTypeSit, api.InterfaceTypeVxlan, api.InterfaceTypeGeneve, api.InterfaceTypeL2tp}, t)
}

// TunnelOf returns the tunnel settings of i, never nil.
func TunnelOf(i api.Interface) api.Tunnel {
	if i.Tunnel == nil {
		return api.Tunnel{}
	}
	return *i.Tunnel
}

// VrfOf maps each interface that is in a VRF to the name of the VRF.
func VrfOf(c Config) map[string]string {
	out := map[string]string{}
	for _, v := range List(c.Vrfs) {
		for _, i := range v.Interfaces {
			out[i] = v.Name
		}
	}
	return out
}

// VrfTable returns the number of the routing table of a VRF. It depends only
// on the name, so that changing one VRF never touches another. The kernel
// tracks the connections of the VRF under the same number.
func VrfTable(name string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return 10000 + int(h.Sum32()%9000)
}

// Canonical writes an address or network in the usual short form, which other
// programs use when they tell about it. Anything else stays as it is.
func Canonical(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.String()
	}
	return s
}

// RoutingIn is the routing configuration of one routing table. All parts are
// set; those that are off are empty.
type RoutingIn struct {
	Vrf      string // empty for the main table
	Routes   []api.Route
	RouterID string
	Bgp      api.Bgp
	Ospf     api.Ospf
	Isis     api.Isis
	Rip      api.Rip
	Bfd      api.Bfd
}

func (r RoutingIn) OspfInterfaces() []api.OspfInterface { return List(r.Ospf.Interfaces) }
func (r RoutingIn) IsisInterfaces() []api.IsisInterface { return List(r.Isis.Interfaces) }
func (r RoutingIn) RipInterfaces() []api.RipInterface   { return List(r.Rip.Interfaces) }

func (r RoutingIn) HasBgp() bool  { return Int(r.Bgp.As) != 0 }
func (r RoutingIn) HasOspf() bool { return len(r.OspfInterfaces()) > 0 }
func (r RoutingIn) HasIsis() bool { return Str(r.Isis.Area) != "" && len(r.IsisInterfaces()) > 0 }
func (r RoutingIn) HasRip() bool  { return len(r.RipInterfaces()) > 0 }

// HasBfd reports whether anything asks for BFD.
func (r RoutingIn) HasBfd() bool {
	return r.HasBgp() && slices.ContainsFunc(List(r.Bgp.Neighbors), func(n api.BgpNeighbor) bool { return Bool(n.Bfd) }) ||
		slices.ContainsFunc(r.OspfInterfaces(), func(i api.OspfInterface) bool { return Bool(i.Bfd) }) ||
		r.HasIsis() && slices.ContainsFunc(r.IsisInterfaces(), func(i api.IsisInterface) bool { return Bool(i.Bfd) })
}

// Dynamic reports whether a routing protocol is on.
func (r RoutingIn) Dynamic() bool { return r.HasBgp() || r.HasOspf() || r.HasIsis() || r.HasRip() }

// RoutingTables returns the routing configuration of the main table, then of
// each VRF.
func RoutingTables(c Config) []RoutingIn {
	fill := func(vrf string, routes []api.Route, r *api.Routing) RoutingIn {
		out := RoutingIn{Vrf: vrf, Routes: routes}
		if r == nil {
			return out
		}
		out.RouterID = Str(r.RouterId)
		if r.Bgp != nil {
			out.Bgp = *r.Bgp
		}
		if r.Ospf != nil {
			out.Ospf = *r.Ospf
		}
		if r.Isis != nil {
			out.Isis = *r.Isis
		}
		if r.Rip != nil {
			out.Rip = *r.Rip
		}
		if r.Bfd != nil {
			out.Bfd = *r.Bfd
		}
		return out
	}
	out := []RoutingIn{fill("", c.Routes, c.Routing)}
	for _, v := range List(c.Vrfs) {
		out = append(out, fill(v.Name, List(v.Routes), v.Routing))
	}
	return out
}

// GatewayInterface returns the static interface of the main routing table
// whose network holds gateway.
func GatewayInterface(c Config, gateway netip.Addr) string {
	return GatewayInterfaceIn(c, "", gateway)
}

// GatewayInterfaceIn is GatewayInterface for the interfaces of one VRF.
func GatewayInterfaceIn(c Config, vrf string, gateway netip.Addr) string {
	vrfOf := VrfOf(c)
	for _, i := range c.Interfaces {
		if vrfOf[i.Name] != vrf {
			continue
		}
		for _, a := range List(i.Addresses) {
			if p, err := netip.ParsePrefix(a); err == nil && p.Contains(gateway) && p.Addr() != gateway {
				return i.Name
			}
		}
	}
	return ""
}

// Area writes an OSPF area as an address. Users may type a number.
func Area(s string) (string, error) {
	if s == "" {
		return "0.0.0.0", nil
	}
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}).String(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return a.String(), nil
	}
	return "", fmt.Errorf("%q is not an area. Use a number or an address, such as 0 or 0.0.0.0", s)
}

// IsisSystemID returns the system ID of r: the configured one, or one made
// from the router ID or the first IPv4 address of an interface that takes part.
func IsisSystemID(c Config, r RoutingIn) string {
	if s := Str(r.Isis.SystemId); s != "" {
		return s
	}
	id, err := netip.ParseAddr(r.RouterID)
	for _, i := range r.IsisInterfaces() {
		for _, x := range c.Interfaces {
			if err == nil || x.Name != i.Interface {
				continue
			}
			for _, a := range List(x.Addresses) {
				if p, perr := netip.ParsePrefix(a); perr == nil && p.Addr().Is4() {
					id, err = p.Addr(), nil
					break
				}
			}
		}
	}
	if err != nil || !id.Is4() {
		return ""
	}
	b := id.As4()
	d := fmt.Sprintf("%03d%03d%03d%03d", b[0], b[1], b[2], b[3])
	return d[:4] + "." + d[4:8] + "." + d[8:]
}

var (
	isisAreaRE   = regexp.MustCompile(`^[0-9A-Fa-f]{2}(\.[0-9A-Fa-f]{4}){0,6}$`)
	isisSystemRE = regexp.MustCompile(`^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}$`)
	// The configuration of FRRouting has no quotes, so some characters cannot be written.
	routingPasswordRE = regexp.MustCompile("^[^\\s!#?|\"'`\\\\]+$")
)

func (v *checker) tunnel(i api.Interface) {
	p := func(f string) []string { return at("interfaces", i.Name, "tunnel", f) }
	if ByCarrier(i.Type) {
		v.carrier(i)
		return
	}
	if i.ProviderRule != nil && *i.ProviderRule != (api.ProviderRule{}) {
		v.add(at("interfaces", i.Name, "providerRule"), "Only 6rd, map-e and map-t interfaces have a rule of the provider")
	}
	if !IsTunnel(i.Type) {
		if i.Tunnel != nil && *i.Tunnel != (api.Tunnel{}) {
			v.add(at("interfaces", i.Name, "tunnel"), "An interface of the type %s has no tunnel settings", i.Type)
		}
		return
	}
	if IsEvpn(i) {
		return // see evpn.go
	}
	t := TunnelOf(i)
	remote, err := netip.ParseAddr(Str(t.Remote))
	if err != nil || remote.Zone() != "" || remote.Is4In6() || remote.IsUnspecified() || remote.IsMulticast() {
		v.add(p("remote"), "%q is not the IP address of a far end", Str(t.Remote))
		return
	}
	if s := Str(t.Local); s != "" {
		if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" || a.Is4() != remote.Is4() || a.IsUnspecified() || a.IsMulticast() {
			v.add(p("local"), "%q is not an address of the same kind as the far end", s)
		} else if i.Type == api.InterfaceTypeGeneve {
			v.add(p("local"), "A geneve tunnel always follows the route to the far end")
		}
	} else if i.Type == api.InterfaceTypeL2tp {
		v.add(p("local"), "An l2tp tunnel needs the address of this firewall")
	} else if remote.Is6() && (i.Type == api.InterfaceTypeGre || i.Type == api.InterfaceTypeIpip) {
		// Linux does not choose a sender for these two.
		v.add(p("local"), "A %s tunnel over IPv6 needs the address of this firewall", i.Type)
	}
	if i.Mode == api.InterfaceModeDhcp && !CarriesEthernet(i.Type) {
		v.add(at("interfaces", i.Name, "mode"), "DHCP does not work on this type of tunnel. Set an address")
	}
	id := Int(t.Id)
	switch i.Type {
	case api.InterfaceTypeVxlan, api.InterfaceTypeGeneve:
		if t.Id == nil || id < 0 || id > 1<<24-1 {
			v.add(p("id"), "Set the network number, between 0 and 16777215")
		}
	case api.InterfaceTypeL2tp:
		if id < 1 || id > 1<<32-1 {
			v.add(p("id"), "Set the tunnel number, between 1 and 4294967295")
		}
		for f, n := range map[string]*int{"peerId": t.PeerId, "sessionId": t.SessionId, "peerSessionId": t.PeerSessionId} {
			if n != nil && (*n < 1 || *n > 1<<32-1) {
				v.add(p(f), "The number must be between 1 and 4294967295")
			}
		}
	case api.InterfaceTypeSit:
		if t.Id != nil {
			v.add(p("id"), "A sit tunnel has no number")
		}
		if remote.Is6() {
			v.add(p("remote"), "A sit tunnel carries IPv6 over IPv4, so its far end has an IPv4 address")
		}
		for _, a := range List(i.Addresses) {
			if pre, err := netip.ParsePrefix(a); err == nil && pre.Addr().Is4() {
				v.add(at("interfaces", i.Name, "addresses"), "A sit tunnel carries only IPv6. Use ipip for %s", a)
			}
		}
	case api.InterfaceTypeIpip:
		if t.Id != nil {
			v.add(p("id"), "An ipip tunnel has no number")
		}
		if remote.Is4() {
			for _, a := range List(i.Addresses) {
				if pre, err := netip.ParsePrefix(a); err == nil && pre.Addr().Is6() {
					v.add(at("interfaces", i.Name, "addresses"), "An ipip tunnel over IPv4 carries only IPv4. Use sit or gre for %s", a)
				}
			}
		}
	case api.InterfaceTypeGre:
		if t.Id != nil && (id < 0 || id > 1<<32-1) {
			v.add(p("id"), "The key must be between 0 and 4294967295")
		}
	}
	if i.Type != api.InterfaceTypeL2tp && (t.PeerId != nil || t.SessionId != nil || t.PeerSessionId != nil) {
		v.add(p("id"), "Only l2tp tunnels have a peer-id and session numbers")
	}
	if t.Port != nil && (*t.Port < 1 || *t.Port > 65535) {
		v.add(p("port"), "The port must be between 1 and 65535")
	} else if t.Port != nil && (i.Type == api.InterfaceTypeGre || i.Type == api.InterfaceTypeIpip || i.Type == api.InterfaceTypeSit) {
		v.add(p("port"), "This type of tunnel does not use a port")
	}
	if t.Ttl != nil && (*t.Ttl < 1 || *t.Ttl > 255) {
		v.add(p("ttl"), "The number of hops must be between 1 and 255")
	} else if t.Ttl != nil && i.Type == api.InterfaceTypeL2tp {
		v.add(p("ttl"), "The number of hops cannot be set for l2tp")
	}
	// The kernel tells tunnels apart by these numbers.
	for _, o := range v.c.Interfaces {
		if o.Name == i.Name {
			break
		}
		ot := TunnelOf(o)
		if o.Type != i.Type {
			continue
		}
		same := Str(ot.Remote) == Str(t.Remote) && Str(ot.Local) == Str(t.Local) && Int(ot.Id) == id && (ot.Id == nil) == (t.Id == nil)
		switch i.Type {
		case api.InterfaceTypeVxlan:
			// Several far ends for one network need a list of them, not two interfaces.
			same = Int(ot.Id) == id && Int(ot.Port) == Int(t.Port)
		case api.InterfaceTypeGeneve:
			same = same && Int(ot.Port) == Int(t.Port)
		case api.InterfaceTypeL2tp:
			same = Int(ot.Id) == id || session(ot) == session(t)
		}
		if same {
			v.add(p("id"), "%s is already the same tunnel", o.Name)
		}
	}
}

func session(t api.Tunnel) int {
	if t.SessionId != nil {
		return *t.SessionId
	}
	return Int(t.Id)
}

func byKey[T any](items []T, key func(T) string) map[string]T {
	out := map[string]T{}
	for _, i := range items {
		out[key(i)] = i
	}
	return out
}

func named(v *checker) (map[string]api.Interface, map[string]api.Address) {
	return byKey(v.c.Interfaces, func(i api.Interface) string { return i.Name }),
		byKey(v.c.Addresses, func(a api.Address) string { return a.Name })
}

func (v *checker) vrfs() {
	ifaces, addrs := named(v)
	vrfs := List(v.c.Vrfs)
	keys(v, "vrfs", vrfs, func(x api.Vrf) string { return x.Name }, ifaceRE,
		"Use up to 15 letters, digits, dots, dashes and underscores, starting with a letter")
	member := map[string]string{}
	for _, i := range v.c.Interfaces {
		for _, m := range List(i.Members) {
			member[m] = i.Name
		}
	}
	in := map[string]string{}
	tables := map[int]string{}
	for _, x := range vrfs {
		p := func(f ...string) []string { return append(at("vrfs", x.Name), f...) }
		if _, ok := ifaces[x.Name]; ok || slices.Contains([]string{"lo", "all", "default", "main"}, x.Name) {
			v.add(p(), "The name %q is already used", x.Name)
		}
		if other, dup := tables[VrfTable(x.Name)]; dup && other != x.Name {
			v.add(p(), "This name cannot be used together with %s. Choose another one", other)
		}
		tables[VrfTable(x.Name)] = x.Name
		refs(v, ifaces, "interface", x.Interfaces, p("interfaces"))
		for _, i := range x.Interfaces {
			if other, dup := in[i]; dup && other != x.Name {
				v.add(p("interfaces"), "%s is already in VRF %s", i, other)
			}
			in[i] = x.Name
			if b := member[i]; b != "" {
				v.add(p("interfaces"), "%s is a member of %s. Put the bridge in the VRF", i, b)
			}
			if ifaces[i].Type == api.InterfaceTypePppoe {
				v.add(p("interfaces"), "%s is a PPPoE connection, which works only in the main routing table", i)
			}
			if ifaces[i].Type == api.InterfaceTypeMobile {
				v.add(p("interfaces"), "%s is a mobile connection, which works only in the main routing table", i)
			}
			if t := ifaces[i].Type; t == api.InterfaceTypeTailscale || t == api.InterfaceTypeCloudflared {
				v.add(p("interfaces"), "%s works only in the main routing table", i)
			}
		}
		keys(v, "vrfs", List(x.Routes), func(r api.Route) string { return r.Destination }, nil, "")
		v.staticRoutes(x.Name, List(x.Routes), addrs, p("routes"))
	}
}

// vrfServices refuses services that listen only in the main routing table.
func (v *checker) vrfServices() {
	vrfOf := VrfOf(v.c)
	for _, d := range v.c.Dhcp {
		if x := vrfOf[d.Interface]; x != "" {
			v.add(at("dhcp", d.Interface), "%s is in VRF %s. The DHCP server works only in the main routing table", d.Interface, x)
		}
	}
	refuse := func(name, what string, path ...string) {
		if x := vrfOf[name]; x != "" {
			v.add(at(path...), "%s is in VRF %s. %s works only in the main routing table", name, x, what)
		}
	}
	if m := v.c.Mdns; m != nil {
		for _, i := range List(m.Interfaces) {
			refuse(i, "Device discovery", "mdns", "interfaces")
		}
	}
	if g := v.c.IgmpProxy; g != nil {
		refuse(Str(g.Upstream), "Multicast", "igmpProxy", "upstream")
		for _, i := range List(g.Downstream) {
			refuse(i, "Multicast", "igmpProxy", "downstream")
		}
	}
	for _, i := range v.c.Interfaces {
		if Str(i.PrefixFrom) != "" {
			refuse(i.Name, "A network from the provider", "interfaces", i.Name, "prefixFrom")
		}
	}
	if s, on := SnmpOn(v.c); on {
		for _, z := range v.c.Zones {
			if !slices.Contains(List(s.Zones), z.Name) {
				continue
			}
			for _, i := range z.Interfaces {
				refuse(i, "SNMP", "telemetry", "snmp", "zones")
			}
		}
	}
	for _, z := range v.c.Zones {
		for _, a := range List(z.Access) {
			if a != api.ZoneAccessDns && a != api.ZoneAccessNtp {
				continue
			}
			if i := slices.IndexFunc(z.Interfaces, func(i string) bool { return vrfOf[i] != "" }); i >= 0 {
				v.add(at("zones", z.Name, "access"), "%s is in VRF %s, where the firewall cannot offer %s", z.Interfaces[i], vrfOf[z.Interfaces[i]], a)
			}
		}
	}
}

// vrfNat refuses source NAT that cannot tell zones of the same VRF apart.
func (v *checker) vrfNat() {
	vrfOf := VrfOf(v.c)
	for _, n := range v.c.SourceNat {
		if Str(n.From) == "" {
			continue
		}
		for _, z := range v.c.Zones {
			if z.Name != *n.From {
				continue
			}
			for _, i := range z.Interfaces {
				for _, x := range List(v.c.Vrfs) {
					for _, other := range x.Interfaces {
						if x.Name == vrfOf[i] && !slices.Contains(z.Interfaces, other) {
							v.add(at("sourceNat", n.Name, "from"), "%s is in VRF %s together with %s, which is not in zone %s. Leave from empty and choose by source address", i, x.Name, other, z.Name)
							return
						}
					}
				}
			}
		}
	}
}

// WayOut tells through which interface a policy route sends traffic.
func WayOut(c Config, r api.PolicyRoute) (iface string, gw netip.Addr) {
	if s := Str(r.Gateway); s != "" {
		gw, _ = netip.ParseAddr(s)
		return GatewayInterfaceIn(c, zoneVrf(c, r.From), gw), gw
	}
	return Str(r.Interface), netip.Addr{}
}

// zoneVrf returns the VRF of the first interface of a zone.
func zoneVrf(c Config, zone string) string {
	for _, z := range c.Zones {
		if z.Name == zone && len(z.Interfaces) > 0 {
			return VrfOf(c)[z.Interfaces[0]]
		}
	}
	return ""
}

func (v *checker) policyRoutes() {
	ifaces, addrs := named(v)
	zones := byKey(v.c.Zones, func(z api.Zone) string { return z.Name })
	svcs := byKey(v.c.Services, func(s api.Service) string { return s.Name })
	rs := List(v.c.PolicyRoutes)
	keys(v, "policyRoutes", rs, func(r api.PolicyRoute) string { return r.Name }, nameRE, nameRule)
	vrfOf := VrfOf(v.c)
	paths := 0
	for _, r := range rs {
		if SteeringOf(r) != "" {
			continue // checked with the rule of SD-WAN and the policy that it comes from
		}
		p := func(f string) []string { return at("policyRoutes", r.Name, f) }
		ref(v, zones, "zone", r.From, p("from"))
		refs(v, addrs, "address object", List(r.Sources), p("sources"))
		refs(v, addrs, "address object", List(r.Destinations), p("destinations"))
		refs(v, svcs, "service", List(r.Services), p("services"))
		vrf := zoneVrf(v.c, r.From)
		for _, i := range zones[r.From].Interfaces {
			if vrfOf[i] != vrf {
				v.add(p("from"), "The interfaces of zone %s are in different VRFs", r.From)
				break
			}
		}
		gw, iface := Str(r.Gateway), Str(r.Interface)
		steered := len(List(r.Lines)) > 0 || Str(r.Site) != ""
		switch {
		case Bool(r.Normal):
			if gw != "" || iface != "" || Bool(r.Strict) || steered {
				v.add(p("normal"), "Traffic that follows the routing table has no gateway, interface, lines or strict setting here")
			}
			continue
		case steered:
			if gw != "" || iface != "" {
				v.add(p("lines"), "Set lines, a gateway or an interface, not more than one of them")
			}
			continue // the rest is checked with SD-WAN
		case gw == "" && iface == "":
			v.add(p("gateway"), "Set a gateway, an interface or SD-WAN lines")
			continue
		case gw != "" && iface != "":
			v.add(p("gateway"), "Set a gateway or an interface, not both")
			continue
		case gw != "":
			if a, err := netip.ParseAddr(gw); err != nil || a.Zone() != "" || a.Is4In6() {
				v.add(p("gateway"), "%q is not an IP address", gw)
			} else if GatewayInterfaceIn(v.c, vrf, a) == "" {
				v.add(p("gateway"), "%s is not in the network of an interface with a static address that uses the same routing table as zone %s", gw, r.From)
			}
		default:
			ref(v, ifaces, "interface", iface, p("interface"))
			i, ok := ifaces[iface]
			if ok && CarriesEthernet(i.Type) && !FindsRouter(i) {
				v.add(p("interface"), "%s does not know its next router. Set the gateway instead", iface)
			}
			if ok && (i.Type == api.InterfaceTypeTailscale || i.Type == api.InterfaceTypeCloudflared) {
				v.add(p("interface"), "%s cannot take traffic for other networks", iface)
			}
			if ok && vrfOf[iface] != vrf {
				v.add(p("interface"), "%s does not use the same routing table as zone %s", iface, r.From)
			}
		}
		if !Bool(r.Disabled) {
			paths++
		}
	}
	if paths > MaxPaths {
		v.add(at("policyRoutes"), "Up to %d policy routes can be on at the same time", MaxPaths)
	}
}

// MaxPaths is how many ways out fit in the packet mark. The last number means
// that a packet is an answer for the proxy of devices.
const MaxPaths = 126

func (v *checker) between(path []string, n *int, low, high int) {
	if n != nil && (*n < low || *n > high) {
		v.add(path, "The number must be between %d and %d", low, high)
	}
}

func (v *checker) routing() {
	ifaces, addrs := named(v)
	vrfOf := VrfOf(v.c)
	for _, r := range RoutingTables(v.c) {
		p := func(f ...string) []string {
			if r.Vrf == "" {
				return append(at("routing"), f...)
			}
			return append(at("vrfs", r.Vrf, "routing"), f...)
		}
		if r.RouterID != "" && !v4(r.RouterID) {
			v.add(p("routerId"), "%q is not written like an IPv4 address", r.RouterID)
		}
		v.between(p("bfd", "intervalMs"), r.Bfd.IntervalMs, 50, 60000)
		v.between(p("bfd", "multiplier"), r.Bfd.Multiplier, 2, 255)
		password := func(path []string, s *string, longest int) {
			if Str(s) != "" && (len(*s) > longest || !routingPasswordRE.MatchString(*s)) {
				v.add(path, "Use up to %d characters, without spaces, quotes and ! # ? | \\", longest)
			}
		}
		// use checks an interface that takes part in a protocol.
		use := func(proto, name string) {
			path := p(proto, "interfaces", name)
			ref(v, ifaces, "interface", name, path)
			if _, ok := ifaces[name]; ok && vrfOf[name] != r.Vrf {
				v.add(path, "%s uses another routing table", name)
			}
			for _, i := range v.c.Interfaces {
				if slices.Contains(List(i.Members), name) {
					v.add(path, "%s is a member of %s. Use the bridge", name, i.Name)
				}
			}
		}
		unique := func(proto string, names []string) {
			for i, n := range names {
				if slices.Contains(names[:i], n) {
					v.add(p(proto, "interfaces", n), "%q is used twice", n)
				}
			}
		}

		// BGP
		if !r.HasBgp() && len(List(r.Bgp.Neighbors)) > 0 {
			v.add(p("bgp", "as"), "Set the autonomous system number of this firewall")
		}
		v.between(p("bgp", "as"), r.Bgp.As, 1, 1<<32-1)
		v.between(p("bgp", "maxPaths"), r.Bgp.MaxPaths, 1, 64)
		for _, n := range List(r.Bgp.Networks) {
			if pre, err := netip.ParsePrefix(n); err != nil || pre.Addr().Is4In6() {
				v.add(p("bgp", "networks"), "%q is not a network", n)
			} else if pre != pre.Masked() {
				v.add(p("bgp", "networks"), "Did you mean %s?", pre.Masked())
			}
		}
		seen := map[netip.Addr]bool{}
		for _, n := range List(r.Bgp.Neighbors) {
			np := func(f string) []string { return p("bgp", "neighbors", n.Address, f) }
			a, err := netip.ParseAddr(n.Address)
			if err != nil || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
				v.add(np("address"), "%q is not the IP address of a neighbor", n.Address)
			} else if seen[a] {
				v.add(np("address"), "%q is used twice", n.Address)
			}
			seen[a] = true
			if n.As < 1 || n.As > 1<<32-1 {
				v.add(np("as"), "Set the autonomous system number of the neighbor, between 1 and 4294967295")
			}
			password(np("password"), n.Password, 80)
			v.between(np("multihop"), n.Multihop, 1, 255)
			v.between(np("holdSeconds"), n.HoldSeconds, 3, 65535)
			if n.Multihop != nil && n.As == Int(r.Bgp.As) {
				v.add(np("multihop"), "Neighbors in the own autonomous system can always be several hops away")
			}
			if Bool(n.RouteReflectorClient) && n.As != Int(r.Bgp.As) {
				v.add(np("routeReflectorClient"), "Only a neighbor in the own autonomous system can be a client")
			}
			if s := Str(n.Source); s != "" {
				if src, err := netip.ParseAddr(s); err == nil {
					if a.IsValid() && src.Is4() != a.Is4() {
						v.add(np("source"), "The source and the neighbor must both be IPv4 or both IPv6")
					}
				} else if _, ok := ifaces[s]; !ok {
					v.add(np("source"), "%q is neither an interface nor an address", s)
				}
			}
			refs(v, addrs, "address object", List(n.Accept), np("accept"))
			refs(v, addrs, "address object", List(n.Announce), np("announce"))
		}

		// OSPF
		var names []string
		areas := map[string]bool{}
		for _, a := range List(r.Ospf.Areas) {
			id, err := Area(a.Area)
			ap := p("ospf", "areas", a.Area)
			switch {
			case err != nil:
				v.add(ap, "%v", err)
			case id == "0.0.0.0":
				v.add(ap, "Area 0 connects all others and is always a normal one")
			case areas[id]:
				v.add(ap, "%q is used twice", a.Area)
			case !a.Type.Valid():
				v.add(append(ap, "type"), "%q is not a type of area", a.Type)
			}
			areas[id] = true
		}
		for _, i := range r.OspfInterfaces() {
			ip := func(f string) []string { return p("ospf", "interfaces", i.Interface, f) }
			use("ospf", i.Interface)
			names = append(names, i.Interface)
			if _, err := Area(Str(i.Area)); err != nil {
				v.add(ip("area"), "%v", err)
			}
			password(ip("password"), i.Password, 16)
			if Str(i.Password) != "" && Bool(r.Ospf.Ipv6) {
				v.add(ip("password"), "The password protects only OSPF for IPv4. Turn off ipv6 or remove the password")
			}
			v.between(ip("cost"), i.Cost, 1, 65535)
			v.between(ip("priority"), i.Priority, 0, 255)
			v.between(ip("helloSeconds"), i.HelloSeconds, 1, 16383)
		}
		unique("ospf", names)

		// IS-IS
		if s := Str(r.Isis.Area); s != "" && !isisAreaRE.MatchString(s) {
			v.add(p("isis", "area"), "%q is not an area address, such as 49.0001", s)
		} else if s == "" && len(r.IsisInterfaces()) > 0 {
			v.add(p("isis", "area"), "Set the area address, such as 49.0001")
		}
		if s := Str(r.Isis.SystemId); s != "" && !isisSystemRE.MatchString(s) {
			v.add(p("isis", "systemId"), "%q is not a system ID, such as 1921.6800.1001", s)
		}
		if r.HasIsis() && IsisSystemID(v.c, r) == "" {
			v.add(p("isis", "systemId"), "Set the system ID or the router ID")
		}
		if r.Isis.Level != nil && !r.Isis.Level.Valid() {
			v.add(p("isis", "level"), "%q is not a level", *r.Isis.Level)
		}
		names = nil
		for _, i := range r.IsisInterfaces() {
			ip := func(f string) []string { return p("isis", "interfaces", i.Interface, f) }
			use("isis", i.Interface)
			names = append(names, i.Interface)
			if x, ok := ifaces[i.Interface]; ok && !CarriesEthernet(x.Type) {
				v.add(ip("interface"), "IS-IS does not run over %s, which carries only IP", i.Interface)
			}
			password(ip("password"), i.Password, 80)
			v.between(ip("metric"), i.Metric, 1, 16777215)
		}
		unique("isis", names)

		// RIP
		names = nil
		for _, i := range r.RipInterfaces() {
			use("rip", i.Interface)
			names = append(names, i.Interface)
			password(p("rip", "interfaces", i.Interface, "password"), i.Password, 16)
			if Str(i.Password) != "" && Bool(r.Rip.Ipv6) {
				v.add(p("rip", "interfaces", i.Interface, "password"), "The password protects only RIP for IPv4. Turn off ipv6 or remove the password")
			}
		}
		unique("rip", names)
		if r.Bgp.Redistribute != nil {
			valid(v, *r.Bgp.Redistribute, p("bgp", "redistribute"))
		}
		if r.Ospf.Redistribute != nil {
			valid(v, *r.Ospf.Redistribute, p("ospf", "redistribute"))
		}
		if r.Isis.Redistribute != nil {
			valid(v, *r.Isis.Redistribute, p("isis", "redistribute"))
		}
		if r.Rip.Redistribute != nil {
			valid(v, *r.Rip.Redistribute, p("rip", "redistribute"))
		}
	}
}

type enum interface {
	~string
	Valid() bool
}

func valid[T enum](v *checker, words []T, path []string) {
	for _, w := range words {
		if !w.Valid() {
			v.add(path, "%q cannot be announced here", string(w))
		}
	}
}

// PrefixesOf returns the networks that cover the named objects.
func PrefixesOf(contents map[string][]ipset.Range, names []string, v4 bool) []netip.Prefix {
	var rs []ipset.Range
	for _, n := range names {
		rs = append(rs, contents[n]...)
	}
	var out []netip.Prefix
	for _, r := range ipset.Merge(ipset.Family(rs, v4)) {
		out = append(out, r.Prefixes()...)
	}
	return out
}
