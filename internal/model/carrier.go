package model

import (
	"net/netip"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// ByCarrier reports whether interfaces of type t carry one version of the
// internet protocol over the other to a provider. internal/carrier runs them,
// because their addresses follow from those of the connection below.
func ByCarrier(t api.InterfaceType) bool { return t == api.InterfaceTypeN6rd || CarriesIPv4(t) }

// CarriesIPv4 is ByCarrier for IPv4 over IPv6.
func CarriesIPv4(t api.InterfaceType) bool {
	return t == api.InterfaceTypeDslite || t == api.InterfaceTypeMapE || t == api.InterfaceTypeMapT
}

// ProviderRule returns the rule of the provider, never nil.
func ProviderRule(i api.Interface) api.ProviderRule {
	if i.ProviderRule == nil {
		return api.ProviderRule{}
	}
	return *i.ProviderRule
}

func rule(i api.Interface) (v6, v4 netip.Prefix) {
	r := ProviderRule(i)
	v6, _ = netip.ParsePrefix(Str(r.Ipv6Prefix))
	v4, _ = netip.ParsePrefix(Str(r.Ipv4Prefix))
	return v6, v4
}

// SixRdLength is the length of the prefix that a 6rd interface gets.
func SixRdLength(i api.Interface) (int, bool) {
	v6, v4 := rule(i)
	if i.Type != api.InterfaceTypeN6rd || !v6.IsValid() {
		return 0, false
	}
	n := v6.Bits() + 32
	if v4.IsValid() {
		n -= v4.Bits()
	}
	return n, n <= 64
}

// SixRdPrefix is the prefix that belongs to the IPv4 address own.
func SixRdPrefix(i api.Interface, own netip.Addr) (netip.Prefix, bool) {
	n, ok := SixRdLength(i)
	v6, v4 := rule(i)
	if !ok || !own.Is4() || v4.IsValid() && !v4.Contains(own) {
		return netip.Prefix{}, false
	}
	b := v6.Masked().Addr().As16()
	setBits(&b, v6.Bits(), n-v6.Bits(), uint64(number(own)))
	return netip.PrefixFrom(netip.AddrFrom16(b), n), true
}

// Mapping is what MAP (RFC 7597 and RFC 7599) makes of a rule and the prefix
// of a customer.
type Mapping struct {
	IPv4  netip.Addr
	IPv6  netip.Addr  // stands for IPv4 and the ports
	Ports [][2]uint16 // empty means all
}

// Map works out the mapping for a customer who has the IPv6 address own.
func Map(i api.Interface, own netip.Addr) (Mapping, bool) {
	r := ProviderRule(i)
	v6, v4 := rule(i)
	if !v6.IsValid() || !v4.IsValid() || !own.Is6() || !v6.Contains(own) {
		return Mapping{}, false
	}
	ea, suffix := Int(r.EaLength), 32-v4.Bits()
	length, psidBits := v6.Bits()+ea, ea-suffix
	offset := 6
	if r.PsidOffset != nil {
		offset = *r.PsidOffset
	}
	if length > 64 || psidBits < 0 || psidBits+offset > 16 {
		return Mapping{}, false
	}
	from := own.As16()
	embedded := bits(from, v6.Bits(), ea)
	psid := embedded & (1<<psidBits - 1)
	a := number(v4.Masked().Addr()) | uint32(embedded>>psidBits)
	m := Mapping{IPv4: netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)})}

	ce := netip.PrefixFrom(own, length).Masked().Addr().As16()
	at := 80
	if Bool(r.DraftAddress) {
		at = 72
	}
	setBits(&ce, at, 32, uint64(a))
	setBits(&ce, at+32, 16, psid)
	m.IPv6 = netip.AddrFrom16(ce)

	if psidBits > 0 {
		each := 16 - offset - psidBits
		first := 0
		if offset > 0 {
			first = 1 // the ports below stay with well-known services
		}
		for n := first; n < 1<<offset; n++ {
			lo := n<<(16-offset) | int(psid)<<each
			m.Ports = append(m.Ports, [2]uint16{uint16(max(lo, 1)), uint16(lo + 1<<each - 1)})
		}
	}
	return m, true
}

func number(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func bits(b [16]byte, at, n int) uint64 {
	var v uint64
	for k := at; k < at+n; k++ {
		v = v<<1 | uint64(b[k/8]>>(7-k%8)&1)
	}
	return v
}

// setBits writes the last n bits of v at position at.
func setBits(b *[16]byte, at, n int, v uint64) {
	for k := range n {
		bit := byte(1) << (7 - (at+k)%8)
		if v>>(n-1-k)&1 == 1 {
			b[(at+k)/8] |= bit
		} else {
			b[(at+k)/8] &^= bit
		}
	}
}

func (v *checker) carrier(i api.Interface) {
	p := func(f ...string) []string { return append(at("interfaces", i.Name), f...) }
	t := TunnelOf(i)
	remote := Str(t.Remote)
	a, err := netip.ParseAddr(remote)
	switch i.Type {
	case api.InterfaceTypeN6rd:
		if err != nil || !a.Is4() {
			v.add(p("tunnel", "remote"), "Enter the IPv4 address of the border relay of your provider")
		}
	case api.InterfaceTypeMapT:
		if n, err := netip.ParsePrefix(remote); err != nil || !n.Addr().Is6() || n != n.Masked() || !slices.Contains([]int{32, 40, 48, 56, 64, 96}, n.Bits()) {
			v.add(p("tunnel", "remote"), "Enter the IPv6 network that stands for IPv4 at your provider (default mapping rule), of length 32, 40, 48, 56, 64 or 96")
		}
	default:
		if err == nil && (!a.Is6() || a.Is4In6() || a.Zone() != "") || err != nil && !HostName(remote) {
			v.add(p("tunnel", "remote"), "Enter the name or IPv6 address of the gateway (AFTR or border relay) of your provider, such as aftr.example.net")
		}
	}
	if s := Str(t.Local); s != "" {
		a, err := netip.ParseAddr(s)
		switch {
		case i.Type == api.InterfaceTypeMapE || i.Type == api.InterfaceTypeMapT:
			v.add(p("tunnel", "local"), "The address of this firewall follows from the rule of the provider")
		case err != nil || a.Is4() != (i.Type == api.InterfaceTypeN6rd) || a.Is4In6() || a.Zone() != "":
			v.add(p("tunnel", "local"), "%q is not an address of the same kind as the far end", s)
		}
	}
	if t.Id != nil || t.PeerId != nil || t.SessionId != nil || t.PeerSessionId != nil || t.Port != nil || t.Ttl != nil {
		v.add(p("tunnel"), "This type of interface has only a far end and an address of this firewall")
	}
	v.providerRule(i)
	if i.Mode != api.InterfaceModeNone {
		v.add(p("mode"), "Set the mode to none. The provider decides the address")
	}
	if VrfOf(v.c)[i.Name] != "" {
		v.add(p(), "This type of interface works only in the main routing table")
	}
	if len(List(Cluster(v.c).Members)) > 1 {
		v.add(p("type"), "This type of interface does not work in a cluster yet. Remove it, or the second member")
	}
	for _, o := range v.c.Interfaces {
		if o.Name < i.Name && ByCarrier(o.Type) && CarriesIPv4(o.Type) == CarriesIPv4(i.Type) {
			v.add(p("type"), "%s does the same already. There can be one", o.Name)
		}
	}
}

func (v *checker) providerRule(i api.Interface) {
	r := ProviderRule(i)
	p := func(f string) []string { return at("interfaces", i.Name, "providerRule", f) }
	if i.Type == api.InterfaceTypeDslite {
		if r != (api.ProviderRule{}) {
			v.add(at("interfaces", i.Name, "providerRule"), "DS-Lite needs no rule")
		}
		return
	}
	v6, err := netip.ParsePrefix(Str(r.Ipv6Prefix))
	if err != nil || !v6.Addr().Is6() || v6 != v6.Masked() || v6.Bits() == 0 || v6.Bits() > 64 {
		v.add(p("ipv6Prefix"), "Enter the IPv6 network of the rule, such as 2001:db8::/32")
		return
	}
	v4, err := netip.ParsePrefix(Str(r.Ipv4Prefix))
	if six := i.Type == api.InterfaceTypeN6rd; (!six || Str(r.Ipv4Prefix) != "") && (err != nil || !v4.Addr().Is4() || v4 != v4.Masked()) {
		v.add(p("ipv4Prefix"), "Enter the IPv4 network of the rule, such as 192.0.2.0/24")
		return
	} else if six {
		if r.EaLength != nil || r.PsidOffset != nil || Bool(r.DraftAddress) {
			v.add(at("interfaces", i.Name, "providerRule"), "A 6rd rule has only an IPv6 and an IPv4 network")
		}
		if n, ok := SixRdLength(i); !ok {
			v.add(p("ipv6Prefix"), "Each customer would get a /%d, but an inside network needs a /64. Check the lengths of both networks", n)
		}
		return
	}
	ea, suffix, offset := Int(r.EaLength), 32-v4.Bits(), 6
	if r.PsidOffset != nil {
		offset = *r.PsidOffset
	}
	switch {
	case ea < suffix:
		v.add(p("eaLength"), "Rules that give a customer more than one IPv4 address are not supported. With this IPv4 network the length is at least %d", suffix)
	case ea > 48 || v6.Bits()+ea > 64:
		v.add(p("eaLength"), "The IPv6 network and the embedded bits are together longer than 64")
	case offset < 0 || offset > 15 || offset+ea-suffix > 16:
		v.add(p("psidOffset"), "No ports are left with this offset")
	}
}
