package ipam

import (
	"math/big"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// unnamed starts the name of a subnet that is not in the address plan. No name
// that a person gives can start with it.
const unnamed = "\x00"

// dhcpSize is how many addresses a proposed DHCP range has at most.
const dhcpSize = 100

// Learned is a network that an interface got from a DHCP server.
type Learned struct {
	Interface string
	Address   netip.Prefix
}

// WithNetworks adds the networks of interfaces to the address plan of c, which
// went through model.Effective, so that a Plan also knows what is free where
// nobody made a plan. live returns the addresses that an interface has now.
func WithNetworks(c model.Config, live func(name string) []netip.Prefix) (model.Config, []Learned) {
	subnets := slices.Clone(model.List(c.Subnets))
	vrfOf := model.VrfOf(c)
	add := func(name string, p netip.Prefix) {
		vrf := vrfOf[name]
		if !slices.ContainsFunc(subnets, func(s api.Subnet) bool {
			x, err := netip.ParsePrefix(s.Prefix)
			return err == nil && x == p.Masked() && model.Str(s.Vrf) == vrf
		}) {
			subnets = append(subnets, api.Subnet{Name: unnamed + name + " " + p.Masked().String(), Prefix: p.Masked().String(), Gateway: model.Ptr(p.Addr().String()), Vrf: &vrf})
		}
	}
	var learned []Learned
	for _, i := range c.Interfaces {
		fixed := networksOf(i)
		for _, p := range fixed {
			add(i.Name, p)
		}
		if i.Mode != api.InterfaceModeDhcp {
			continue
		}
		for _, p := range live(i.Name) {
			if p.Addr().Is4() && network(p) && !slices.Contains(fixed, p) {
				add(i.Name, p)
				learned = append(learned, Learned{i.Name, p})
			}
		}
	}
	c.Subnets = &subnets
	return c, learned
}

// Interfaces returns the networks of each interface of c, with the address of the
// firewall there. live returns the addresses that an interface has now.
func Interfaces(c model.Config, live func(name string) []netip.Prefix) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	_, learned := WithNetworks(c, live)
	for _, i := range c.Interfaces {
		if l := networksOf(i); len(l) > 0 {
			out[i.Name] = l
		}
	}
	for _, l := range learned {
		out[l.Interface] = append(out[l.Interface], l.Address)
	}
	return out
}

// network reports whether other machines can have an address next to p.
func network(p netip.Prefix) bool {
	return p.Bits() > 0 && !p.IsSingleIP() && !p.Addr().IsLinkLocalUnicast()
}

func networksOf(i api.Interface) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range model.List(i.Addresses) {
		if p, err := netip.ParsePrefix(s); err == nil && network(p) {
			out = append(out, p)
		}
	}
	return out
}

// Networks describes the networks of interfaces and then the other subnets. The
// configuration of p comes from WithNetworks, as does learned.
func (p *Plan) Networks(learned []Learned) []api.KnownNetwork {
	out := []api.KnownNetwork{}
	vrfOf := model.VrfOf(p.c)
	seen := map[int]bool{}
	add := func(name string, a netip.Prefix, fromDhcp bool) {
		vrf := vrfOf[name]
		n := slices.IndexFunc(p.subnets, func(s model.Planned) bool { return s.Net == a.Masked() && model.Str(s.Vrf) == vrf })
		if n < 0 {
			return
		}
		seen[n] = true
		x := p.network(n, fromDhcp)
		x.Interface, x.Address = &name, model.Ptr(a.Addr().String())
		out = append(out, x)
	}
	for _, i := range p.c.Interfaces {
		for _, a := range networksOf(i) {
			add(i.Name, a, false)
		}
		for _, l := range learned {
			if l.Interface == i.Name {
				add(i.Name, l.Address, true)
			}
		}
	}
	for n := range p.subnets {
		if !seen[n] {
			out = append(out, p.network(n, false))
		}
	}
	return out
}

func (p *Plan) network(n int, learned bool) api.KnownNetwork {
	s := p.subnets[n]
	known := p.known(n)
	// The name of a network without one is only used here.
	known = slices.DeleteFunc(known, func(u use) bool { return strings.HasPrefix(u.Name, unnamed) })
	x := api.KnownNetwork{Prefix: s.Net.String(), Learned: learned, Uses: shown(known)}
	if v := model.Str(s.Vrf); v != "" {
		x.Vrf = &v
	}
	if !strings.HasPrefix(s.Name, unnamed) {
		x.Subnet = &s.Name
	}
	// The network of a provider is not ours to take addresses from.
	if learned && !s.Net.Addr().IsPrivate() || p.parent(n) || p.allowed(n) != nil {
		return x
	}
	free := ipset.Subtract([]ipset.Range{ipset.FromPrefix(s.Net)}, append(p.taken(n, p.known(n)), ends(s.Net)...))
	if len(free) > 0 {
		x.Free = model.Ptr(free[0].From.String())
	}
	if s.Net.Addr().Is4() && !learned {
		x.Dhcp = p.dhcp(s, free)
	}
	return x
}

// dhcp returns the range of the plan for subnet s, or proposes one of what is free.
func (p *Plan) dhcp(s model.Planned, free []ipset.Range) *api.KnownRange {
	for _, a := range model.List(p.c.Allocations) {
		if a.Subnet != s.Name || a.Use == nil || *a.Use != api.AllocationUseDhcp || len(s.Users) > 1 {
			continue
		}
		if r, err := ipset.Parse(a.Address); err == nil {
			return &api.KnownRange{Start: r.From.String(), End: r.To.String(), Planned: &a.Name}
		}
	}
	size := func(r ipset.Range) int64 { return new(big.Int).Sub(number(r.To), number(r.From)).Int64() + 1 }
	pick := func(from netip.Addr, n int64) *api.KnownRange {
		to := address(new(big.Int).Add(number(from), big.NewInt(n-1)), 32)
		return &api.KnownRange{Start: from.String(), End: to.String()}
	}
	// From .100 on is where people expect it, and leaves room before it.
	usual := address(new(big.Int).Add(number(s.Net.Addr()), big.NewInt(100)), 32)
	var best ipset.Range
	for _, r := range free {
		if !usual.Less(r.From) && !r.To.Less(usual) && size(ipset.Range{From: usual, To: r.To}) >= dhcpSize {
			return pick(usual, dhcpSize)
		}
		if !best.From.IsValid() || size(r) > size(best) {
			best = r
		}
	}
	if !best.From.IsValid() {
		return nil
	}
	return pick(best.From, min(size(best), dhcpSize))
}
