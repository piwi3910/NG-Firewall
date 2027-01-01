package catalog

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ipam"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// Auto stands for an address that the firewall chooses.
const Auto = "auto"

// planning reports whether c notes the addresses of its containers in the address
// plan. The plan of a central server is that of all its firewalls, so what runs on the
// server itself stays out of it: the same names there would take the place of theirs.
func planning(c model.Config) bool { return !model.IsServer(c) }

// named reports whether something that can stand for an address has the name.
func named(c model.Config, name string) bool {
	return slices.ContainsFunc(c.Addresses, func(x api.Address) bool { return x.Name == name }) ||
		slices.ContainsFunc(model.List(c.Subnets), func(x api.Subnet) bool { return x.Name == name }) ||
		slices.ContainsFunc(model.List(c.Allocations), func(x api.Allocation) bool { return x.Name == name })
}

// block finds a free network of the size that apps get, in a part of the plan that is
// there to be divided: nothing but subnets in it so far.
func block(c model.Config, s Surroundings) (netip.Prefix, bool) {
	if s.Plan == nil || !planning(c) {
		return netip.Prefix{}, false
	}
	e := model.Effective(c)
	p := s.Plan(e)
	all := p.Status().Subnets
	// The smallest ones first: a site before the company around it.
	slices.SortStableFunc(all, func(a, b api.SubnetStatus) int { return b.Depth - a.Depth })
	for _, x := range all {
		n, err := netip.ParsePrefix(x.Prefix)
		if err != nil || !n.Addr().Is4() || n.Bits() >= appBits || !x.Available || x.Vrf != nil || slices.ContainsFunc(x.Uses, func(u api.AddressUse) bool {
			return u.Kind != api.AddressUseKindSubnet && u.Kind != api.AddressUseKindGateway
		}) {
			continue
		}
		if f, err := p.FreeNetwork(x.Name, appBits); err == nil {
			if n, err := netip.ParsePrefix(f); err == nil {
				return n, true
			}
		}
	}
	return netip.Prefix{}, false
}

// appBits is the size of a new network for apps.
const appBits = 24

// planNetwork puts the network of iface, which the firewall made for apps, into the
// address plan. One from before the plan knew apps gets there too.
func planNetwork(c *model.Config, iface string) {
	i, ok := model.FindInterface(model.Effective(*c), iface)
	if !ok || !planning(*c) || named(*c, iface) || model.Str(i.Description) != appsDescription {
		return
	}
	nets := networks(i)
	if len(nets) != 1 || model.VrfOf(*c)[iface] != "" {
		return
	}
	n := nets[0]
	next := *c
	x := api.Subnet{Name: iface, Prefix: n.Masked().String(), Description: i.Description}
	if n.Addr() != n.Masked().Addr().Next() {
		x.Gateway = model.Ptr(n.Addr().String())
	}
	next.Subnets = model.Ptr(append(slices.Clone(model.List(c.Subnets)), x))
	// A plan that says something else about this network has precedence.
	if len(model.Validate(next)) <= len(model.Validate(*c)) {
		*c = next
	}
}

// subnetOf finds the subnet of the plan that a lies in.
func subnetOf(c model.Config, vrf string, a netip.Addr) (string, bool) {
	plan := model.Plan(c)
	n := model.Innermost(plan, vrf, netip.PrefixFrom(a, a.BitLen()))
	if n < 0 || !planning(c) {
		return "", false
	}
	return plan[n].Name, true
}

// note writes a into the address plan under name, and returns what to enter where the
// address is used: that name, or the address when the plan does not have its network.
func note(c *model.Config, name, about, iface string, a netip.Addr) string {
	s, ok := subnetOf(*c, model.VrfOf(*c)[iface], a)
	if !ok || named(*c, name) {
		return a.String()
	}
	c.Allocations = model.Ptr(append(slices.Clone(model.List(c.Allocations)), api.Allocation{Name: name, Subnet: s, Address: a.String(), Description: &about}))
	return name
}

// forget takes what note wrote for name out of the plan.
func forget(c *model.Config, name string) {
	if l := slices.DeleteFunc(slices.Clone(model.List(c.Allocations)), func(x api.Allocation) bool { return x.Name == name }); len(l) == 0 {
		c.Allocations = nil
	} else {
		c.Allocations = &l
	}
}

// mayGive says why this firewall cannot give away addresses in the network of i: a
// central server can have given it to another one.
func mayGive(c model.Config, i api.Interface, s Surroundings) error {
	if s.Plan == nil || len(model.List(c.Subnets)) == 0 {
		return nil
	}
	var p *ipam.Plan
	for _, n := range networks(i) {
		name, ok := subnetOf(c, model.VrfOf(c)[i.Name], n.Addr())
		if !ok {
			continue
		}
		if p == nil {
			p = s.Plan(c)
		}
		if err := p.Allowed(name); err != nil {
			return err
		}
	}
	return nil
}

// Assign gives the containers and virtual machines of c whose address is auto a free
// one. Those without a network yet keep the word, and Validate asks for what is missing.
func Assign(c *model.Config, s Surroundings) error {
	for i, x := range model.Containers(*c) {
		a, err := assign(c, s, false, x.Name, x.Interface, x.Address)
		if err != nil {
			return err
		}
		list := slices.Clone(model.Containers(*c))
		list[i].Address = a
		c.Containers = &list
	}
	for i, x := range model.Machines(*c) {
		a, err := assign(c, s, true, x.Name, x.Interface, x.Address)
		if err != nil {
			return err
		}
		list := slices.Clone(model.Machines(*c))
		list[i].Address = a
		c.VirtualMachines = &list
	}
	return nil
}

// assign returns what to enter as the address of a container or machine called name on iface,
// which is address itself when it asks for nothing.
func assign(c *model.Config, s Surroundings, machine bool, name, iface, address string) (string, error) {
	kind := "container"
	if machine {
		kind = "virtual machine"
	}
	if address != Auto || iface == "" || !model.ContainerName(name) {
		return address, nil
	}
	e := model.Effective(*c)
	f, ok := model.FindInterface(e, iface)
	if !ok || !joins(f, machine) || len(networks(f)) == 0 {
		return address, nil
	}
	planNetwork(c, iface)
	e = model.Effective(*c)
	f, _ = model.FindInterface(e, iface)
	if err := mayGive(e, f, s); err != nil {
		return "", fmt.Errorf("%s %s: %w", kind, name, err)
	}
	a, err := free(e, f, "", 1, s.Seen)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", kind, name, err)
	}
	planned := name
	for n := 2; named(*c, planned); n++ {
		planned = fmt.Sprintf("%s-%d", name, n)
	}
	return note(c, planned, strings.ToUpper(kind[:1])+kind[1:]+" "+name, iface, a[0]), nil
}

var errNoWeb = errors.New("this app has no web page that the reverse proxy could offer")
