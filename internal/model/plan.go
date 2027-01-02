package model

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// Planned is a subnet of the address plan, with its place among the others.
type Planned struct {
	api.Subnet
	Net     netip.Prefix
	Gateway netip.Addr
	Around  int // index of the smallest subnet around it, or -1
	Depth   int
	Users   []string // firewalls that use it, its own or those of a subnet around it
}

// Plan returns the subnets of c that make sense, in the order of their
// addresses, each followed by those inside it.
func Plan(c Config) []Planned {
	var out []Planned
	for _, s := range List(c.Subnets) {
		if p, ok := subnetPrefix(s.Prefix); ok {
			x := Planned{Subnet: s, Net: p, Gateway: firstHost(p)}
			if a, ok := oneAddress(Str(s.Gateway)); ok {
				x.Gateway = a
			}
			out = append(out, x)
		}
	}
	slices.SortStableFunc(out, func(a, b Planned) int {
		return cmp.Or(strings.Compare(Str(a.Vrf), Str(b.Vrf)), a.Net.Addr().Compare(b.Net.Addr()), cmp.Compare(a.Net.Bits(), b.Net.Bits()))
	})
	for i := range out {
		x := &out[i]
		x.Around = i - 1
		for x.Around >= 0 && !around(out[x.Around], *x) {
			x.Around = out[x.Around].Around
		}
		x.Users = List(x.Firewalls)
		if x.Around >= 0 {
			x.Depth = out[x.Around].Depth + 1
			if len(x.Users) == 0 {
				x.Users = out[x.Around].Users
			}
		}
	}
	return out
}

func around(outer, inner Planned) bool {
	return Str(outer.Vrf) == Str(inner.Vrf) && outer.Net.Bits() <= inner.Net.Bits() && outer.Net.Contains(inner.Net.Addr())
}

func subnetPrefix(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	return p, err == nil && p == p.Masked() && !p.Addr().Is4In6()
}

// firstHost is the lowest address of p that a machine can have.
func firstHost(p netip.Prefix) netip.Addr {
	if p.Bits() >= p.Addr().BitLen()-1 {
		return p.Addr()
	}
	return p.Addr().Next()
}

// Innermost finds the smallest subnet that holds all of p. It returns -1 when
// there is none.
func Innermost(plan []Planned, vrf string, p netip.Prefix) int {
	best := -1
	for i, s := range plan {
		if Str(s.Vrf) == vrf && s.Net.Bits() <= p.Bits() && s.Net.Contains(p.Addr()) && (best < 0 || s.Net.Bits() > plan[best].Net.Bits()) {
			best = i
		}
	}
	return best
}

// PlanName is the name of this firewall in the address plan.
func PlanName(c Config) string {
	if IsClient(c) {
		return Str(Central(c).Name)
	}
	return c.System.Hostname
}

// SharesPlan reports whether other firewalls have the same address plan.
func SharesPlan(c Config) bool { return IsClient(c) || IsServer(c) }

func isDevice(a api.Allocation) bool { return a.Use == nil || *a.Use == api.AllocationUseDevice }
func isDhcp(a api.Allocation) bool   { return a.Use != nil && *a.Use == api.AllocationUseDhcp }

// Effective returns c as the features see it, with what the address plan says
// filled in and without what is turned off. Subnets and allocations become address objects, interfaces get the
// addresses that they name, and DHCP and DNS learn about the planned devices.
// The services and address objects that every firewall knows join those of c.
// Policies that do more than allow and deny are taken apart, see withPolicies.
// Names of address objects give way to their addresses where a feature needs those.
// It leaves c alone, and the result can go through it again unchanged. The
// configuration that is stored and shown never went through it.
func Effective(c Config) Config { return withThreatObjects(withDecoys(effective(c))) }

func effective(c Config) Config { return complete(withoutOff(c)) }

// complete is effective with what is turned off.
func complete(c Config) Config {
	c = withPortal(withWebPolicies(withPolicies(withProxies(withSets(withClusterProxies(withOwnServers(withDomains(withServices(withAddresses(c))))))))))
	if len(List(c.Subnets)) == 0 && len(List(c.Allocations)) == 0 {
		c.Addresses = withKnown(c.Addresses)
		return c
	}
	plan := Plan(c)
	subnets := map[string]Planned{}
	for _, s := range plan {
		subnets[s.Name] = s
	}
	allocs := map[string]api.Allocation{}
	for _, a := range List(c.Allocations) {
		allocs[a.Name] = a
	}
	c.Addresses = withKnown(planObjects(c))

	c.Interfaces = slices.Clone(c.Interfaces)
	for n := range c.Interfaces {
		i := &c.Interfaces[n]
		if i.Addresses == nil {
			continue
		}
		as := slices.Clone(*i.Addresses)
		for k, s := range as {
			if x, ok := subnets[s]; ok {
				as[k] = netip.PrefixFrom(x.Gateway, x.Net.Bits()).String()
			} else if x, ok := allocs[s]; ok {
				if a, ok := oneAddress(x.Address); ok && subnets[x.Subnet].Net.IsValid() {
					as[k] = netip.PrefixFrom(a, subnets[x.Subnet].Net.Bits()).String()
				}
			}
		}
		i.Addresses = &as
	}

	vrfOf := VrfOf(c)
	c.Dhcp = slices.Clone(c.Dhcp)
	for n := range c.Dhcp {
		planDhcp(&c.Dhcp[n], c, vrfOf[c.Dhcp[n].Interface], subnets)
	}
	planNames(&c)
	return c
}

// planObjects returns the address objects with those of the plan. An object that
// has the name already stays, which Validate reports.
func planObjects(c Config) []api.Address {
	out := slices.Clone(c.Addresses)
	known := map[string]bool{}
	for _, a := range out {
		known[a.Name] = true
	}
	add := func(name, value string, about *string) {
		if _, err := ipset.Parse(value); err == nil && !known[name] {
			known[name] = true
			out = append(out, api.Address{Name: name, Type: api.AddressTypeStatic, Values: &[]string{value}, Description: about})
		}
	}
	for _, s := range List(c.Subnets) {
		add(s.Name, s.Prefix, s.Description)
	}
	for _, a := range List(c.Allocations) {
		add(a.Name, a.Address, a.Description)
	}
	return out
}

// planDhcp takes the range and the devices of a DHCP server from the plan.
func planDhcp(d *api.DhcpServer, c Config, vrf string, subnets map[string]Planned) {
	i, _ := FindInterface(c, d.Interface)
	served := map[string]bool{} // subnets that the interface is in
	for _, s := range List(i.Addresses) {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		for _, x := range subnets {
			if Str(x.Vrf) == vrf && x.Net == p.Masked() {
				served[x.Name] = true
			}
		}
	}
	if len(served) == 0 {
		return
	}
	reserved := slices.Clone(List(d.Reservations))
	for _, a := range List(c.Allocations) {
		if !served[a.Subnet] {
			continue
		}
		// Where several firewalls serve one network, each needs its own range.
		if isDhcp(a) && d.Start == "" && d.End == "" && len(subnets[a.Subnet].Users) < 2 {
			if r, err := ipset.Parse(a.Address); err == nil {
				d.Start, d.End = r.From.String(), r.To.String()
			}
		}
		mac, err := net.ParseMAC(Str(a.Mac))
		if _, one := oneAddress(a.Address); err != nil || !one || !isDevice(a) {
			continue
		}
		if !slices.ContainsFunc(reserved, func(r api.Reservation) bool {
			m, _ := net.ParseMAC(r.Mac)
			return r.Name == a.Name || r.Address == a.Address || m.String() == mac.String()
		}) {
			reserved = append(reserved, api.Reservation{Name: a.Name, Mac: mac.String(), Address: a.Address})
		}
	}
	if len(reserved) > len(List(d.Reservations)) {
		d.Reservations = &reserved
	}
}

// planNames lets the DNS service know the planned devices.
func planNames(c *Config) {
	hosts := slices.Clone(List(c.Dns.Hosts))
	known := map[string]bool{}
	for _, h := range hosts {
		known[strings.ToLower(h.Name)] = true
	}
	for _, d := range c.Dhcp {
		for _, r := range List(d.Reservations) {
			// A name with another address there would get two answers.
			if !slices.ContainsFunc(List(c.Allocations), func(a api.Allocation) bool { return a.Name == r.Name && a.Address == r.Address }) {
				known[strings.ToLower(r.Name)] = true
			}
		}
	}
	for _, a := range List(c.Allocations) {
		n := strings.ToLower(a.Name)
		if _, one := oneAddress(a.Address); one && isDevice(a) && !known[n] && HostName(a.Name) {
			known[n] = true
			hosts = append(hosts, api.DnsHost{Name: a.Name, Address: a.Address})
		}
	}
	if len(hosts) > len(List(c.Dns.Hosts)) {
		c.Dns.Hosts = &hosts
	}
}

// PlanTaken lists what the plan keeps others from choosing by themselves:
// allocations, gateways and subnets inside the network p.
func PlanTaken(c Config, vrf string, p netip.Prefix) []ipset.Range {
	var out []ipset.Range
	in := map[string]bool{}
	for _, s := range Plan(c) {
		if Str(s.Vrf) != vrf || !s.Net.Overlaps(p) {
			continue
		}
		in[s.Name] = true
		if s.Net.Bits() > p.Bits() {
			out = append(out, ipset.FromPrefix(s.Net))
		} else if s.Net == p.Masked() {
			out = append(out, ipset.Range{From: s.Gateway, To: s.Gateway})
		}
	}
	for _, a := range List(c.Allocations) {
		if r, err := ipset.Parse(a.Address); err == nil && in[a.Subnet] {
			out = append(out, r)
		}
	}
	return ipset.Merge(out)
}

// plan checks the address plan. It sees the configuration after Effective.
func (v *checker) plan() {
	subnets := keys(v, "subnets", List(v.c.Subnets), func(s api.Subnet) string { return s.Name }, nameRE, nameRule)
	allocs := keys(v, "allocations", List(v.c.Allocations), func(a api.Allocation) string { return a.Name }, nameRE, nameRule)
	for _, s := range SharedConfigs(v.c) {
		if s.Config != nil && len(List(s.Config.Subnets))+len(List(s.Config.Allocations)) > 0 {
			v.add(at("central", "shared", s.Name, "config", "subnets"), "Put this into the IPAM of this server itself. All firewalls get that")
		}
	}
	if len(subnets) == 0 && len(allocs) == 0 {
		return
	}
	for _, a := range v.c.Addresses {
		_, s := subnets[a.Name]
		x, l := allocs[a.Name]
		switch {
		case s && l:
			v.add(at("allocations", a.Name), "There is a subnet with this name already")
		case (s && !slices.Equal(List(a.Values), []string{subnets[a.Name].Prefix})) || (l && !slices.Equal(List(a.Values), []string{x.Address})):
			v.add(at(map[bool]string{true: "subnets", false: "allocations"}[s], a.Name), "There is an address object with this name already. Both can be used in the same places, so they need different names")
		}
	}
	v.subnets()
	plan := Plan(v.c)
	v.allocations(plan)
	v.handedOut(plan)
}

func (v *checker) subnets() {
	c := Central(v.c)
	for _, s := range List(v.c.Subnets) {
		p := func(f string) []string { return at("subnets", s.Name, f) }
		pre, ok := subnetPrefix(s.Prefix)
		if !ok {
			if x, err := netip.ParsePrefix(s.Prefix); err == nil && !x.Addr().Is4In6() {
				v.add(p("prefix"), "Did you mean %s?", x.Masked())
			} else {
				v.add(p("prefix"), "%q is not a network, such as 10.1.0.0/16", s.Prefix)
			}
			continue
		}
		if g := Str(s.Gateway); g != "" {
			a, ok := oneAddress(g)
			if !ok || !pre.Contains(a) || !usable(pre, a) {
				v.add(p("gateway"), "%q is not an address that a machine in %s can have", g, pre)
			}
		}
		for n, f := range List(s.Firewalls) {
			if IsServer(v.c) && f != PlanName(v.c) && !slices.ContainsFunc(List(c.Firewalls), func(x api.ManagedFirewall) bool { return x.Name == f }) {
				v.add(p("firewalls"), "There is no managed firewall named %q", f)
			}
			if slices.Contains(List(s.Firewalls)[:n], f) {
				v.add(p("firewalls"), "%q is listed twice", f)
			}
		}
	}
	plan := Plan(v.c)
	for _, s := range plan {
		if s.Around < 0 {
			continue
		}
		o := plan[s.Around]
		if o.Net == s.Net {
			v.add(at("subnets", s.Name, "prefix"), "%s is the same network", o.Name)
		}
		for _, f := range List(s.Firewalls) {
			if len(o.Users) > 0 && !slices.Contains(o.Users, f) {
				v.add(at("subnets", s.Name, "firewalls"), "%s is inside %s, which belongs to %s", s.Name, o.Name, strings.Join(o.Users, " and "))
			}
		}
	}
}

// usable reports whether a machine in p can have the address a.
func usable(p netip.Prefix, a netip.Addr) bool {
	r := ipset.FromPrefix(p)
	return p.Bits() >= p.Addr().BitLen()-1 || a != r.From && (a.Is6() || a != r.To)
}

func (v *checker) allocations(plan []Planned) {
	type item struct {
		api.Allocation
		r   ipset.Range
		vrf string
	}
	var all []item
	macs := map[string]string{}
	for _, a := range List(v.c.Allocations) {
		p := func(f string) []string { return at("allocations", a.Name, f) }
		n := slices.IndexFunc(plan, func(s Planned) bool { return s.Name == a.Subnet })
		if n < 0 {
			if !slices.ContainsFunc(List(v.c.Subnets), func(s api.Subnet) bool { return s.Name == a.Subnet }) {
				v.add(p("subnet"), "There is no subnet named %q", a.Subnet)
			}
			continue
		}
		s := plan[n]
		if a.Use != nil && !a.Use.Valid() {
			v.add(p("use"), "%q is not a use", *a.Use)
		}
		r, err := ipset.Parse(a.Address)
		if err != nil {
			v.add(p("address"), "%v", err)
			continue
		}
		if !s.Net.Contains(r.From) || !s.Net.Contains(r.To) {
			v.add(p("address"), "%s is not inside %s, which is %s", a.Address, s.Name, s.Net)
			continue
		}
		for _, x := range plan {
			if x.Around == n && x.Net.Bits() > s.Net.Bits() && overlap(ipset.FromPrefix(x.Net), r) {
				v.add(p("address"), "%s belongs to %s, a subnet of %s", a.Address, x.Name, s.Name)
			}
		}
		mac, err := net.ParseMAC(Str(a.Mac))
		if Str(a.Mac) != "" {
			switch k := a.Subnet + " " + mac.String(); {
			case err != nil || len(mac) != 6:
				v.add(p("mac"), "%q is not a hardware address, such as 00:11:22:33:44:55", *a.Mac)
			case !isDevice(a):
				v.add(p("mac"), "Only a device has a hardware address")
			case !r.From.Is4():
				v.add(p("mac"), "Fixed addresses by hardware address work only for IPv4")
			case macs[k] != "":
				v.add(p("mac"), "%s has the same hardware address in this subnet", macs[k])
			default:
				macs[k] = a.Name
			}
		}
		switch {
		case isDevice(a):
			if _, one := oneAddress(a.Address); !one {
				v.add(p("address"), "A device has one address. Use reserved or dhcp for more")
			} else if !usable(s.Net, r.From) {
				v.add(p("address"), "%s is the network or broadcast address of %s", a.Address, s.Name)
			}
		case isDhcp(a):
			if !r.From.Is4() || !usable(s.Net, r.From) || !usable(s.Net, r.To) {
				v.add(p("address"), "DHCP hands out a range of IPv4 addresses without the first and last of the subnet")
			} else if !r.From.Less(r.To) {
				v.add(p("address"), "Enter a range, such as 10.1.2.100-10.1.2.199")
			}
		}
		if !s.Gateway.Less(r.From) && !r.To.Less(s.Gateway) {
			v.add(p("address"), "%s is the address of the firewall in %s", s.Gateway, s.Name)
		}
		all = append(all, item{a, r, Str(s.Vrf)})
	}
	slices.SortStableFunc(all, func(a, b item) int {
		return cmp.Or(strings.Compare(a.vrf, b.vrf), a.r.From.Compare(b.r.From))
	})
	for i, a := range all {
		for _, b := range all[i+1:] {
			if a.vrf != b.vrf || a.r.To.Less(b.r.From) {
				break
			}
			// The DHCP server keeps a device with its hardware address out of the
			// range by itself.
			if isDhcp(a.Allocation) && isDevice(b.Allocation) && Str(b.Mac) != "" || isDhcp(b.Allocation) && isDevice(a.Allocation) && Str(a.Mac) != "" {
				continue
			}
			if isDhcp(a.Allocation) && isDevice(b.Allocation) || isDhcp(b.Allocation) && isDevice(a.Allocation) {
				d, r := b, a
				if isDhcp(b.Allocation) {
					d, r = a, b
				}
				v.add(at("allocations", d.Name, "address"), "DHCP hands out this address, from %s. Enter the hardware address of the device, or use an address outside the range", r.Name)
				continue
			}
			v.add(at("allocations", b.Name, "address"), "%s has this address already", a.Name)
		}
	}
	// What was typed at the DHCP server must agree with the plan.
	for _, d := range v.c.Dhcp {
		for _, r := range List(d.Reservations) {
			mac, _ := net.ParseMAC(r.Mac)
			for _, a := range all {
				other, _ := net.ParseMAC(Str(a.Mac))
				if a.vrf == VrfOf(v.c)[d.Interface] && a.r.From == a.r.To && r.Address == a.r.From.String() && other.String() != mac.String() {
					v.add(at("dhcp", d.Interface, "reservations", r.Name, "address"), "IPAM has %s for %s, with another hardware address or none", r.Address, a.Name)
				}
			}
		}
	}
}

func overlap(a, b ipset.Range) bool {
	return a.From.Is4() == b.From.Is4() && !a.To.Less(b.From) && !b.To.Less(a.From)
}

// handedOut refuses to hand out addresses that belong to another firewall.
func (v *checker) handedOut(plan []Planned) {
	if !SharesPlan(v.c) {
		return
	}
	me, vrfOf := PlanName(v.c), VrfOf(v.c)
	check := func(iface string, r ipset.Range, path []string) {
		for i, s := range plan {
			if Str(s.Vrf) != vrfOf[iface] || !overlap(ipset.FromPrefix(s.Net), r) || len(s.Users) == 0 || slices.Contains(s.Users, me) {
				continue
			}
			// A subnet inside it can still be ours.
			if in := Innermost(plan, vrfOf[iface], netip.PrefixFrom(r.From, r.From.BitLen())); in >= 0 && in != i && plan[in].Net.Bits() > s.Net.Bits() && slices.Contains(plan[in].Users, me) {
				continue
			}
			v.add(path, "%s belongs to %s in IPAM. This firewall is %s there and cannot hand out its addresses", s.Name, strings.Join(s.Users, " and "), me)
			return
		}
	}
	for _, d := range v.c.Dhcp {
		if r, err := ipset.Parse(d.Start + "-" + d.End); err == nil {
			check(d.Interface, r, at("dhcp", d.Interface, "start"))
		}
	}
	for _, i := range v.c.Interfaces {
		s := Ipsec(i)
		for f, x := range map[string]string{"addressPool": Str(s.AddressPool), "addressPoolIpv6": Str(s.AddressPoolIpv6)} {
			if p, err := netip.ParsePrefix(x); err == nil {
				check(i.Name, ipset.FromPrefix(p), at("interfaces", i.Name, "ipsec", f))
			}
		}
	}
}
