package model

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ipset"
)

// Nat64Interface is where the translator between IPv6 and IPv4 takes packets.
const Nat64Interface = "nat64"

// Nat64Pool has an IPv4 address for each device whose traffic is translated.
// They exist only inside the firewall. The network is set aside for tests of
// network equipment, so nobody uses it on the internet or in an office.
var Nat64Pool = netip.MustParsePrefix("198.18.0.0/16")

// Nat64Host is the address of the translator itself, in a network nobody else
// has. It sends the messages about packets that are too large.
var Nat64Host = netip.MustParseAddr("fd6e:6766:6464::1")

// Nat64 returns the settings of the translator, and whether it is on.
func Nat64(c Config) (api.Nat64, bool) {
	if c.Nat64 == nil {
		return api.Nat64{}, false
	}
	return *c.Nat64, Bool(c.Nat64.Enabled)
}

// Nat64Prefix is the network that stands for all IPv4 addresses.
func Nat64Prefix(c Config) netip.Prefix {
	n, _ := Nat64(c)
	if p, err := netip.ParsePrefix(Str(n.Prefix)); err == nil {
		return p
	}
	return netip.MustParsePrefix("64:ff9b::/96")
}

// Ipv6Only lists the interfaces whose devices need no IPv4 address.
func Ipv6Only(c Config) []string {
	n, on := Nat64(c)
	if !on {
		return nil
	}
	return List(n.Ipv6OnlyNetworks)
}

// Embed gives the IPv6 address that stands for the IPv4 address a.
func Embed(prefix netip.Prefix, a netip.Addr) netip.Addr {
	b, v4 := prefix.Masked().Addr().As16(), a.As4()
	copy(b[12:], v4[:])
	return netip.AddrFrom16(b)
}

// HostPart reads the end of an IPv6 address, such as ::10. It is the part that
// stays when the provider changes the prefix.
func HostPart(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() {
		return netip.Addr{}, false
	}
	b := a.As16()
	return a, [8]byte(b[:8]) == [8]byte{}
}

// WithHostPart joins the network of p, a /64, and the end of an address.
func WithHostPart(p netip.Prefix, host netip.Addr) netip.Addr {
	b, h := p.Addr().As16(), host.As16()
	copy(b[8:], h[8:])
	return netip.AddrFrom16(b)
}

// HasIPv6Network reports whether devices on i can have an IPv6 address, from
// the provider or from a fixed network.
func HasIPv6Network(i api.Interface) bool {
	return Str(i.PrefixFrom) != "" || slices.ContainsFunc(List(i.Addresses), func(a string) bool {
		p, err := netip.ParsePrefix(a)
		return err == nil && p.Addr().Is6() && p.Bits() == 64
	})
}

// AssignsIPv6 reports whether devices get IPv6 addresses with DHCPv6.
func AssignsIPv6(d api.DhcpServer) bool {
	return d.Ipv6 != nil && (*d.Ipv6 == api.DhcpServerIpv6Assigned || *d.Ipv6 == api.DhcpServerIpv6Both)
}

// PrefixNat returns the networks that a rule translates one to one.
func PrefixNat(r api.SourceNat) (inside, outside netip.Prefix, ok bool) {
	inside, err1 := netip.ParsePrefix(Str(r.InsidePrefix))
	outside, err2 := netip.ParsePrefix(Str(r.OutsidePrefix))
	return inside, outside, err1 == nil && err2 == nil
}

func (v *checker) prefixNat(r api.SourceNat, p func(string) []string) {
	in, out := Str(r.InsidePrefix), Str(r.OutsidePrefix)
	if in == "" && out == "" {
		return
	}
	a, b, ok := PrefixNat(r)
	bad := func(n netip.Prefix) bool { return n != n.Masked() || n.Addr().Is4In6() || n.Bits() == 0 }
	switch {
	case !ok || bad(a) || bad(b):
		v.add(p("insidePrefix"), "Enter two networks, such as fd00:1::/56 and 2001:db8:1::/56")
	case a.Addr().Is4() != b.Addr().Is4() || a.Bits() != b.Bits():
		v.add(p("outsidePrefix"), "Both networks must be of the same kind and size")
	case a.Overlaps(b):
		v.add(p("outsidePrefix"), "Use two different networks")
	}
	if Str(r.Address) != "" || Bool(r.Ipv6) || len(List(r.Sources)) > 0 {
		v.add(p("insidePrefix"), "A rule for two networks has no sources, address or ipv6 of its own")
	}
}

func (v *checker) nat64() {
	n, on := Nat64(v.c)
	for _, i := range v.c.Interfaces {
		if i.Name == Nat64Interface {
			v.add(at("interfaces", i.Name), "%q is the name of the translator between IPv6 and IPv4. Choose another", i.Name)
		}
		for _, a := range List(i.Addresses) {
			if p, err := netip.ParsePrefix(a); err == nil && on && (p.Overlaps(Nat64Pool) || p.Overlaps(Nat64Prefix(v.c))) {
				v.add(at("interfaces", i.Name, "addresses"), "The translator between IPv6 and IPv4 uses this network itself")
			}
		}
	}
	if s := Str(n.Prefix); s != "" {
		if p, err := netip.ParsePrefix(s); err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Bits() != 96 || p != p.Masked() {
			v.add(at("nat64", "prefix"), "%q is not an IPv6 network of length 96, such as 64:ff9b::/96", s)
		}
	}
	if !on {
		return
	}
	vrfOf := VrfOf(v.c)
	i := slices.IndexFunc(v.c.Zones, func(z api.Zone) bool { return z.Name == Str(n.Zone) })
	if i < 0 {
		v.add(at("nat64", "zone"), "Choose the zone of the internet connection")
	} else {
		for _, x := range v.c.Zones[i].Interfaces {
			if vrfOf[x] != "" {
				v.add(at("nat64", "zone"), "%s is in a VRF. The translator works only in the main routing table", x)
			}
		}
	}
	dns := map[string]bool{}
	for _, z := range v.c.Zones {
		for _, x := range z.Interfaces {
			dns[x] = z.Access != nil && slices.Contains(*z.Access, api.ZoneAccessDns)
		}
	}
	for k, name := range List(n.Ipv6OnlyNetworks) {
		p := at("nat64", "ipv6OnlyNetworks")
		x, ok := v.byName(name)
		switch {
		case !ok:
			v.add(p, "There is no interface named %q", name)
		case slices.Contains(List(n.Ipv6OnlyNetworks)[:k], name):
			v.add(p, "%q is listed twice", name)
		case vrfOf[name] != "":
			v.add(p, "%s is in a VRF. The translator works only in the main routing table", name)
		case !HasIPv6Network(x):
			v.add(p, "%s has no IPv6 network. Give it a part of the provider's prefix, or a fixed address with /64", name)
		case !dns[name]:
			v.add(p, "The zone of %s has no access to the DNS service of the firewall, which these devices need", name)
		}
	}
}

func (v *checker) hostPart(s *string, p []string) {
	if Str(s) == "" {
		return
	}
	if _, ok := HostPart(*s); !ok {
		v.add(p, "%q is not the end of an IPv6 address, such as ::10", *s)
	}
}

// interfaceObject checks an address object that follows interfaces.
func (v *checker) interfaceObject(a api.Address, ifaces map[string]api.Interface) {
	p := func(f string) []string { return at("addresses", a.Name, f) }
	if a.Type != api.AddressTypeInterface {
		if len(List(a.Interfaces)) > 0 || Str(a.HostPart) != "" {
			v.add(p("interfaces"), "Only an interface object has interfaces and a host part")
		}
		return
	}
	if len(List(a.Interfaces)) == 0 {
		v.add(p("interfaces"), "Add an interface")
	}
	refs(v, ifaces, "interface", List(a.Interfaces), p("interfaces"))
	v.hostPart(a.HostPart, p("hostPart"))
}

// dhcpv6 checks the IPv6 side of a DHCP server.
func (v *checker) dhcpv6(d api.DhcpServer, i api.Interface) {
	p := func(f ...string) []string { return append(at("dhcp", d.Interface), f...) }
	if d.Ipv6 != nil && *d.Ipv6 != "" && !d.Ipv6.Valid() {
		v.add(p("ipv6"), "%q is not a way to hand out IPv6 addresses", *d.Ipv6)
	} else if AssignsIPv6(d) && !HasIPv6Network(i) {
		v.add(p("ipv6"), "%s has no IPv6 network. Give it a part of the provider's prefix, or a fixed address with /64", d.Interface)
	}
	seen := map[netip.Addr]string{}
	for _, r := range List(d.Reservations) {
		rp := p("reservations", r.Name, "hostPart")
		if Str(r.HostPart) == "" {
			continue
		}
		h, ok := HostPart(*r.HostPart)
		if v.hostPart(r.HostPart, rp); !ok {
			continue
		}
		if !AssignsIPv6(d) {
			v.add(rp, "Set ipv6 of this server to assigned or both first")
		}
		if h == netip.MustParseAddr("::1") {
			v.add(rp, "The firewall has the address that ends with ::1")
		}
		if other := seen[h]; other != "" {
			v.add(rp, "%s already has this address", other)
		}
		seen[h] = r.Name
	}
}

// dslite checks an interface that carries IPv4 over the IPv6 of a provider.
func (v *checker) dslite(i api.Interface) {
	p := func(f string) []string { return at("interfaces", i.Name, "tunnel", f) }
	t := TunnelOf(i)
	remote := Str(t.Remote)
	a, err := netip.ParseAddr(remote)
	if err == nil && (!a.Is6() || a.Is4In6() || a.Zone() != "") || err != nil && !HostName(remote) {
		v.add(p("remote"), "Enter the name or IPv6 address of the AFTR of your provider, such as aftr.example.net")
	}
	if s := Str(t.Local); s != "" {
		if a, err := netip.ParseAddr(s); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
			v.add(p("local"), "%q is not an IPv6 address", s)
		}
	}
	if t.Id != nil || t.PeerId != nil || t.SessionId != nil || t.PeerSessionId != nil || t.Port != nil || t.Ttl != nil {
		v.add(at("interfaces", i.Name, "tunnel"), "A dslite interface has only a far end and an address of this firewall")
	}
	if i.Mode != api.InterfaceModeNone {
		v.add(at("interfaces", i.Name, "mode"), "Set the mode to none. The address inside this tunnel is always the same")
	}
	if VrfOf(v.c)[i.Name] != "" {
		v.add(at("interfaces", i.Name), "A dslite interface works only in the main routing table")
	}
	if len(List(Cluster(v.c).Members)) > 1 {
		v.add(at("interfaces", i.Name, "type"), "A dslite interface does not work in a cluster yet. Remove it, or the second member")
	}
	for _, o := range v.c.Interfaces {
		if o.Type == api.InterfaceTypeDslite && o.Name < i.Name {
			v.add(at("interfaces", i.Name, "type"), "%s is a dslite interface already. There can be one", o.Name)
		}
	}
}

// ByFamily splits addresses into IPv4 and IPv6.
func ByFamily(l []string) (v4, v6 []string) {
	for _, s := range l {
		if strings.Contains(s, ":") {
			v6 = append(v6, s)
		} else {
			v4 = append(v4, s)
		}
	}
	return v4, v6
}

// Embedded adds to rs the IPv6 addresses that stand for the IPv4 ones.
func Embedded(prefix netip.Prefix, rs []ipset.Range) []ipset.Range {
	out := slices.Clone(rs)
	for _, r := range rs {
		if r.From.Is4() {
			out = append(out, ipset.Range{From: Embed(prefix, r.From), To: Embed(prefix, r.To)})
		}
	}
	return ipset.Merge(out)
}
