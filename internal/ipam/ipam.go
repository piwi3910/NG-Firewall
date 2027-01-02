// Package ipam knows which addresses of the address plan are in use, by whom,
// and which are free.
package ipam

import (
	"cmp"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	maxUses     = 1000 // shown per subnet
	maxWarnings = 50
)

// Live is what the firewall learned from the network.
type Live struct {
	Leases []api.Lease
	Seen   map[string]string // hardware address by address
}

// Own lists the addresses that this firewall uses or hands out. c went through
// model.Effective.
func Own(c model.Config, live Live) []api.AddressUse {
	var out []api.AddressUse
	vrfOf := model.VrfOf(c)
	add := func(address string, kind api.AddressUseKind, name, mac, vrf string) {
		if r, err := ipset.Parse(address); err == nil {
			u := api.AddressUse{Address: r.String(), Kind: kind, Name: name}
			if mac != "" {
				u.Mac = &mac
			}
			if vrf != "" {
				u.Vrf = &vrf
			}
			out = append(out, u)
		}
	}
	for _, i := range c.Interfaces {
		vrf := vrfOf[i.Name]
		tunnel := model.Tunnel(i.Type) || i.Type == api.InterfaceTypeGre || i.Type == api.InterfaceTypeIpip || i.Type == api.InterfaceTypeSit
		for _, s := range model.List(i.Addresses) {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			kind := api.AddressUseKindNetwork
			// Both ends of a small tunnel network are firewalls, so two of them
			// using it is no mistake.
			if tunnel && p.Addr().BitLen()-p.Bits() < 3 {
				kind = api.AddressUseKindVpn
			}
			add(p.Masked().String(), kind, i.Name, "", vrf)
			add(p.Addr().String(), api.AddressUseKindInterface, i.Name, "", vrf)
		}
		for _, p := range model.Peers(i) {
			for _, n := range model.List(p.Networks) {
				if !strings.HasSuffix(n, "/0") {
					add(n, api.AddressUseKindVpn, p.Name, "", vrf)
				}
			}
		}
		for _, cl := range model.OpenvpnClients(i) {
			for _, n := range slices.Concat(model.List(cl.Addresses), model.List(cl.Networks)) {
				add(n, api.AddressUseKindVpn, cl.Name, "", vrf)
			}
		}
		for _, n := range model.List(model.Openvpn(i).RemoteNetworks) {
			add(n, api.AddressUseKindRoute, i.Name, "", vrf)
		}
		s := model.Ipsec(i)
		add(model.Str(s.AddressPool), api.AddressUseKindNetwork, i.Name, "", vrf)
		add(model.Str(s.AddressPoolIpv6), api.AddressUseKindNetwork, i.Name, "", vrf)
		for _, n := range model.List(s.RemoteNetworks) {
			add(n, api.AddressUseKindRoute, i.Name, "", vrf)
		}
	}
	for _, m := range model.List(model.Cluster(c).Members) {
		for _, a := range model.List(m.Addresses) {
			if p, err := netip.ParsePrefix(a); err == nil {
				add(p.Addr().String(), api.AddressUseKindInterface, m.Name, "", "")
			}
		}
	}
	for _, d := range c.Dhcp {
		vrf := vrfOf[d.Interface]
		add(d.Start+"-"+d.End, api.AddressUseKindDhcp, d.Interface, "", vrf)
		for _, r := range model.List(d.Reservations) {
			add(r.Address, api.AddressUseKindReservation, r.Name, r.Mac, vrf)
		}
	}
	for _, x := range model.Containers(c) {
		add(x.Address, api.AddressUseKindContainer, x.Name, "", vrfOf[x.Interface])
	}
	for _, x := range model.Machines(c) {
		add(x.Address, api.AddressUseKindVirtualMachine, x.Name, model.MachineAddress(x), vrfOf[x.Interface])
	}
	for _, d := range c.Devices {
		for _, a := range model.List(d.Addresses) {
			add(a, api.AddressUseKindDevice, d.Name, "", "")
		}
	}
	routes := func(l []api.Route, vrf string) {
		for _, r := range l {
			if strings.Contains(r.Destination, "/") && !strings.HasSuffix(r.Destination, "/0") {
				add(r.Destination, api.AddressUseKindRoute, cmp.Or(r.Gateway, model.Str(r.Interface)), "", vrf)
			}
		}
	}
	routes(c.Routes, "")
	for _, v := range model.List(c.Vrfs) {
		routes(model.List(v.Routes), v.Name)
	}
	known := map[string]bool{}
	for _, a := range model.List(c.Allocations) {
		known[a.Address] = true
	}
	for _, l := range live.Leases {
		add(l.Address, api.AddressUseKindLease, cmp.Or(model.Str(l.Hostname), l.Mac), l.Mac, "")
	}
	for _, u := range out {
		known[u.Address] = true
	}
	for a, mac := range live.Seen {
		// Devices choose many IPv6 addresses themselves, which says nothing.
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() && !known[a] {
			add(a, api.AddressUseKindSeen, mac, mac, "")
		}
	}
	slices.SortStableFunc(out, compare)
	return slices.CompactFunc(out, same)
}

func compare(a, b api.AddressUse) int {
	x, _ := ipset.Parse(a.Address)
	y, _ := ipset.Parse(b.Address)
	return cmp.Or(x.From.Compare(y.From), y.To.Compare(x.To), strings.Compare(string(a.Kind), string(b.Kind)), strings.Compare(a.Name, b.Name))
}

func same(a, b api.AddressUse) bool {
	return a.Address == b.Address && a.Kind == b.Kind && a.Name == b.Name && model.Str(a.Vrf) == model.Str(b.Vrf) && model.Str(a.Firewall) == model.Str(b.Firewall)
}

// Join puts lists of uses together.
func Join(lists ...[]api.AddressUse) []api.AddressUse {
	out := slices.Concat(lists...)
	slices.SortStableFunc(out, compare)
	return slices.CompactFunc(out, same)
}

// Plan is the address plan with everything that is known about its addresses.
type Plan struct {
	c       model.Config
	subnets []model.Planned
	uses    []use
	me      string
	managed func(subnet string) bool
}

type use struct {
	api.AddressUse
	r ipset.Range
}

// New puts together the plan of c, which went through model.Effective. Uses
// without a firewall are of this one. managed says whether a subnet comes from a
// central server.
func New(c model.Config, uses []api.AddressUse, managed func(subnet string) bool) *Plan {
	p := &Plan{c: c, subnets: model.Plan(c), me: model.PlanName(c), managed: managed}
	for _, u := range uses {
		if r, err := ipset.Parse(u.Address); err == nil {
			p.uses = append(p.uses, use{u, r})
		}
	}
	return p
}

// whole says that a use is about a network and not each address in it.
func whole(k api.AddressUseKind) bool {
	return k == api.AddressUseKindNetwork || k == api.AddressUseKindRoute || k == api.AddressUseKindVpn || k == api.AddressUseKindSubnet
}

func inside(outer, r ipset.Range) bool {
	return outer.From.Is4() == r.From.Is4() && !r.From.Less(outer.From) && !outer.To.Less(r.To)
}

func overlaps(a, b ipset.Range) bool {
	return a.From.Is4() == b.From.Is4() && !a.To.Less(b.From) && !b.To.Less(a.From)
}

// parent reports whether there are subnets inside subnet n.
func (p *Plan) parent(n int) bool {
	return n+1 < len(p.subnets) && p.subnets[n+1].Around == n
}

// known lists what is inside subnet n, without what a subnet inside it has.
func (p *Plan) known(n int) []use {
	s := p.subnets[n]
	net := ipset.FromPrefix(s.Net)
	var out, children []use
	for i, x := range p.subnets {
		if x.Around == n && i != n {
			r := ipset.FromPrefix(x.Net)
			children = append(children, use{api.AddressUse{Address: r.String(), Kind: api.AddressUseKindSubnet, Name: x.Name}, r})
		}
	}
	add := func(u use) {
		if !slices.ContainsFunc(children, func(c use) bool { return inside(c.r, u.r) }) {
			out = append(out, u)
		}
	}
	if !p.parent(n) || model.Str(s.Subnet.Gateway) != "" {
		g := ipset.Range{From: s.Gateway, To: s.Gateway}
		add(use{api.AddressUse{Address: g.String(), Kind: api.AddressUseKindGateway, Name: s.Name}, g})
	}
	for _, a := range model.List(p.c.Allocations) {
		if r, err := ipset.Parse(a.Address); err == nil && (a.Subnet == s.Name || strings.HasPrefix(s.Name, unnamed) && inside(net, r)) {
			add(use{api.AddressUse{Address: r.String(), Kind: api.AddressUseKindAllocation, Name: a.Name, Mac: a.Mac}, r})
		}
	}
	for _, u := range p.uses {
		if model.Str(u.Vrf) == model.Str(s.Vrf) && inside(net, u.r) {
			add(u)
		}
	}
	out = append(out, children...)
	slices.SortStableFunc(out, func(a, b use) int { return compare(a.AddressUse, b.AddressUse) })
	return out
}

// taken returns the ranges in subnet n that cannot be given away.
func (p *Plan) taken(n int, known []use) []ipset.Range {
	net := ipset.FromPrefix(p.subnets[n].Net)
	var out []ipset.Range
	for _, u := range known {
		// A network that is all of the subnet is the subnet in use.
		if !whole(u.Kind) || u.r != net {
			out = append(out, u.r)
		}
	}
	return ipset.Merge(out)
}

// ends are the addresses of a network that no machine can have.
func ends(p netip.Prefix) []ipset.Range {
	r := ipset.FromPrefix(p)
	if p.Addr().BitLen()-p.Bits() < 2 {
		return nil
	}
	out := []ipset.Range{{From: r.From, To: r.From}}
	if p.Addr().Is4() {
		out = append(out, ipset.Range{From: r.To, To: r.To})
	}
	return out
}

func number(a netip.Addr) *big.Int { return new(big.Int).SetBytes(a.AsSlice()) }

func size(rs []ipset.Range) *big.Int {
	n := new(big.Int)
	for _, r := range rs {
		n.Add(n, new(big.Int).Add(new(big.Int).Sub(number(r.To), number(r.From)), big.NewInt(1)))
	}
	return n
}

// Status describes all subnets.
func (p *Plan) Status() api.AddressPlan {
	out := api.AddressPlan{Subnets: []api.SubnetStatus{}, Warnings: p.warnings()}
	for n, s := range p.subnets {
		known := p.known(n)
		all := ipset.Subtract([]ipset.Range{ipset.FromPrefix(s.Net)}, ends(s.Net))
		taken := p.taken(n, known)
		total, used := size(all), size(ipset.Subtract(taken, ends(s.Net)))
		x := api.SubnetStatus{Name: s.Name, Description: s.Description, Prefix: s.Net.String(), Vrf: s.Vrf, Depth: s.Depth,
			Firewalls: append([]string{}, s.Users...), Available: p.allowed(n) == nil, Uses: []api.AddressUse{}}
		// Larger numbers are not exact in a browser.
		if total.BitLen() <= 53 {
			x.Total, x.Used = model.Ptr(total.Int64()), model.Ptr(used.Int64())
		}
		x.UsedPercent, _ = new(big.Rat).SetFrac(new(big.Int).Mul(used, big.NewInt(100)), total).Float64()
		if x.Available && !p.parent(n) {
			if free := ipset.Subtract(all, taken); len(free) > 0 {
				x.NextFree = model.Ptr(free[0].From.String())
			}
		}
		x.Uses = shown(known)
		out.Subnets = append(out.Subnets, x)
	}
	return out
}

func shown(known []use) []api.AddressUse {
	out := []api.AddressUse{}
	for _, u := range known[:min(len(known), maxUses)] {
		out = append(out, u.AddressUse)
	}
	return out
}

// allowed says why this firewall cannot give away addresses of subnet n.
func (p *Plan) allowed(n int) error {
	s := p.subnets[n]
	switch {
	case !model.IsClient(p.c):
		return nil
	case len(s.Users) > 1 && slices.Contains(s.Users, p.me):
		return fmt.Errorf("%s share %s, so only the central server can tell what is free", strings.Join(s.Users, " and "), s.Name)
	case slices.Contains(s.Users, p.me):
		return nil
	case len(s.Users) > 0:
		return fmt.Errorf("%s belongs to %s. This firewall is %s in IPAM", s.Name, strings.Join(s.Users, " and "), p.me)
	}
	for i := n; i >= 0; i = p.subnets[i].Around {
		if p.managed(p.subnets[i].Name) {
			return fmt.Errorf("the central server has not given %s to a firewall yet, so another one could use the same addresses", s.Name)
		}
	}
	return nil
}

// ErrUnknown is returned for a subnet that is not in the plan.
type ErrUnknown string

func (e ErrUnknown) Error() string { return fmt.Sprintf("there is no subnet named %q", string(e)) }

func (p *Plan) find(subnet string) (int, error) {
	n := slices.IndexFunc(p.subnets, func(s model.Planned) bool { return s.Name == subnet })
	if n < 0 {
		return n, ErrUnknown(subnet)
	}
	return n, p.allowed(n)
}

// Allowed says why this firewall cannot give away addresses of a subnet, or nothing.
func (p *Plan) Allowed(subnet string) error {
	_, err := p.find(subnet)
	return err
}

// Users names the firewalls that use a subnet.
func (p *Plan) Users(subnet string) []string {
	if n, _ := p.find(subnet); n >= 0 {
		return p.subnets[n].Users
	}
	return nil
}

// Free finds the lowest count free addresses in a row.
func (p *Plan) Free(subnet string, count int) (string, error) {
	n, err := p.find(subnet)
	if err != nil {
		return "", err
	}
	s := p.subnets[n]
	taken := append(p.taken(n, p.known(n)), ends(s.Net)...)
	want := big.NewInt(int64(max(count, 1)))
	for _, r := range ipset.Subtract([]ipset.Range{ipset.FromPrefix(s.Net)}, taken) {
		if size([]ipset.Range{r}).Cmp(want) >= 0 {
			if count <= 1 {
				return r.From.String(), nil
			}
			last := new(big.Int).Add(number(r.From), new(big.Int).Sub(want, big.NewInt(1)))
			return r.From.String() + "-" + address(last, r.From.BitLen()).String(), nil
		}
	}
	if count > 1 {
		return "", fmt.Errorf("%s has no %d free addresses in a row left", s.Name, count)
	}
	return "", fmt.Errorf("%s has no free address left", s.Name)
}

func address(n *big.Int, bits int) netip.Addr {
	a, _ := netip.AddrFromSlice(n.FillBytes(make([]byte, bits/8)))
	return a
}

// FreeNetwork finds the lowest free network with prefix length bits.
func (p *Plan) FreeNetwork(subnet string, bits int) (string, error) {
	n, err := p.find(subnet)
	if err != nil {
		return "", err
	}
	s := p.subnets[n]
	if bits <= s.Net.Bits() || bits > s.Net.Addr().BitLen() {
		return "", fmt.Errorf("choose a prefix length from %d to %d for a network inside %s", s.Net.Bits()+1, s.Net.Addr().BitLen(), s.Net)
	}
	net := ipset.FromPrefix(s.Net)
	var taken []ipset.Range
	for _, u := range p.known(n) {
		if u.Kind == api.AddressUseKindGateway && model.Str(s.Subnet.Gateway) == "" {
			continue // only a guess, and a divided subnet has no gateway
		}
		if u.r == net && u.Kind != api.AddressUseKindRoute {
			return "", fmt.Errorf("all of %s is one network already, at %s", s.Name, cmp.Or(model.Str(u.Firewall), u.Name))
		}
		if u.r != net {
			taken = append(taken, u.r)
		}
	}
	step := new(big.Int).Lsh(big.NewInt(1), uint(s.Net.Addr().BitLen()-bits))
	for _, r := range ipset.Subtract([]ipset.Range{net}, taken) {
		from := number(r.From)
		if rest := new(big.Int).Mod(from, step); rest.Sign() > 0 {
			from.Add(from, new(big.Int).Sub(step, rest))
		}
		if last := new(big.Int).Sub(new(big.Int).Add(from, step), big.NewInt(1)); last.Cmp(number(r.To)) <= 0 {
			return netip.PrefixFrom(address(from, r.From.BitLen()), bits).String(), nil
		}
	}
	return "", fmt.Errorf("%s has no free network of this size left", s.Name)
}

func (p *Plan) warnings() []string {
	out := []string{}
	add := func(format string, args ...any) {
		if s := fmt.Sprintf(format, args...); !slices.Contains(out, s) && len(out) < maxWarnings {
			out = append(out, s)
		}
	}
	at := func(u use) string { return cmp.Or(model.Str(u.Firewall), p.me) }
	var nets []use
	for _, u := range p.uses {
		if u.Kind == api.AddressUseKindNetwork {
			nets = append(nets, u)
		}
	}
	smallest := func(u use) int {
		return model.Innermost(p.subnets, model.Str(u.Vrf), u.r.Prefixes()[0])
	}
	for i, a := range nets {
		for _, b := range nets[i+1:] {
			if at(a) == at(b) || !overlaps(a.r, b.r) || model.Str(a.Vrf) != model.Str(b.Vrf) {
				continue
			}
			if n := smallest(a); n >= 0 && slices.Contains(p.subnets[n].Users, at(a)) && slices.Contains(p.subnets[n].Users, at(b)) {
				continue // meant to be so
			}
			add("%s and %s both use %s", at(a), at(b), b.r)
		}
	}
	if model.SharesPlan(p.c) {
		for _, u := range nets {
			n := smallest(u)
			if n < 0 || slices.Contains(p.subnets[n].Users, at(u)) {
				continue
			}
			if s := p.subnets[n]; len(s.Users) > 0 {
				add("%s uses %s, which belongs to %s", at(u), u.r, strings.Join(s.Users, " and "))
			} else if model.IsServer(p.c) && model.Str(u.Firewall) != "" || model.IsClient(p.c) && p.managed(s.Name) {
				add("%s uses %s in %s, which is not assigned to a firewall", at(u), u.r, s.Name)
			}
		}
	}
	planned := map[string]api.Allocation{}
	for _, a := range model.List(p.c.Allocations) {
		if model.Str(a.Mac) != "" {
			planned[a.Address] = a
		}
	}
	for _, u := range p.uses {
		a, ok := planned[u.Address]
		if !ok || u.Mac == nil || u.Kind != api.AddressUseKindLease && u.Kind != api.AddressUseKindSeen {
			continue
		}
		want, _ := net.ParseMAC(*a.Mac)
		if is, err := net.ParseMAC(*u.Mac); err == nil && is.String() != want.String() {
			add("%s is planned for %s, but the device %s uses it", u.Address, a.Name, is)
		}
	}
	return out
}
