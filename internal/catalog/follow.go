package catalog

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// place is where a container or virtual machine is.
type place struct {
	name, uuid, iface, address string
	machine                    bool
}

func places(c model.Config) []place {
	var out []place
	for _, x := range model.Containers(c) {
		out = append(out, place{x.Name, model.Str(x.Uuid), x.Interface, x.Address, false})
	}
	for _, x := range model.Machines(c) {
		out = append(out, place{x.Name, model.Str(x.Uuid), x.Interface, x.Address, true})
	}
	return out
}

func find(l []place, x place) (place, bool) {
	i := slices.IndexFunc(l, func(y place) bool { return y.machine == x.machine && x.uuid != "" && y.uuid == x.uuid })
	if i < 0 {
		i = slices.IndexFunc(l, func(y place) bool {
			return y.machine == x.machine && y.name == x.name && (x.uuid == "" || y.uuid == "")
		})
	}
	if i < 0 {
		return place{}, false
	}
	return l[i], true
}

// Follow brings what belongs to the containers and virtual machines of c in line with
// what somebody changed since before: where one is now, and whether it is still there.
func Follow(c *model.Config, before model.Config, s Surroundings) {
	now := places(*c)
	for _, old := range places(before) {
		switch x, ok := find(now, old); {
		case !ok:
			clean(c, before, old.name)
		case x.iface != old.iface || x.address != old.address:
			move(c, before, old, x, s)
		}
	}
}

// Delete takes the container or virtual machine called name out of c, with all that
// is only there for it.
func Delete(c *model.Config, name string) error {
	if !slices.ContainsFunc(places(*c), func(x place) bool { return x.name == name }) {
		return ErrNotInstalled
	}
	before := *c
	c.VirtualMachines = model.Ptr(slices.DeleteFunc(slices.Clone(model.Machines(*c)), func(x api.VirtualMachine) bool { return x.Name == name }))
	c.Containers = model.Ptr(slices.DeleteFunc(slices.Clone(model.Containers(*c)), func(x api.Container) bool { return x.Name == name }))
	clean(c, before, name)
	return nil
}

// With lists the containers that go together with the container or virtual machine called
// name, which comes first. An app can have more than one.
func With(c model.Config, name string) []string {
	out := []string{name}
	if _, ps, err := parts(c, name); err == nil {
		for p := range ps {
			if p != name {
				out = append(out, p)
			}
		}
	}
	slices.Sort(out[1:])
	return out
}

// Removes lists the containers and virtual machines that Remove takes away for name,
// which can also be what a file or chart was imported as.
func Removes(c model.Config, name string) []string {
	if _, _, err := parts(c, name); err == nil {
		return With(c, name)
	}
	return project(c, name)
}

// project lists the containers that a file or chart made under name.
func project(c model.Config, name string) []string {
	var out []string
	for _, x := range model.Containers(c) {
		if _, kind, space, _ := objectOf(ownerOf(x.Description)); kind == "pod" && space == name {
			out = append(out, x.Name)
		}
	}
	return out
}

// Goes tells what Delete takes away besides name itself, and what still names an object
// of it afterwards. With installed it is about Remove, which knows imported projects, and
// one of those can have the name of its main container.
func Goes(c model.Config, name string, installed bool) ([]api.Change, []api.Reference, error) {
	next, names, one := model.Clone(c), []string{name}, name
	remove := Delete
	if installed {
		remove = Remove
		if _, _, err := parts(c, name); err != nil {
			names, one = project(c, name), "" // all its containers are worth telling
		}
	}
	if err := remove(&next, name); err != nil {
		return nil, nil, err
	}
	changes := slices.DeleteFunc(model.Diff(c, next), func(x api.Change) bool {
		return len(x.Path) > 1 && x.Path[1] == one && (x.Path[0] == "containers" || x.Path[0] == "virtualMachines")
	})
	uses := []api.Reference{}
	var own []string
	for _, n := range names {
		own = append(own, objects(c, n)...)
	}
	for _, n := range own {
		for _, l := range []string{"addresses", "allocations"} {
			if slices.ContainsFunc(next.Addresses, func(x api.Address) bool { return x.Name == n }) != (l == "addresses") {
				continue
			}
			if r, err := model.References(next, "", l, n); err == nil {
				uses = append(uses, r...)
			}
		}
	}
	return changes, uses, nil
}

// objects are the names that stand for the address of the container or virtual machine
// called name, and for nothing else.
func objects(c model.Config, name string) []string {
	var out []string
	address := addressOf(model.Effective(c), name)
	raw := addressOf(c, name)
	for _, n := range []string{name, raw} {
		if slices.Contains(out, n) || n == raw && raw == address {
			continue
		}
		if slices.ContainsFunc(c.Addresses, func(x api.Address) bool {
			return x.Name == n && slices.Equal(model.List(x.Values), []string{address})
		}) || slices.ContainsFunc(model.List(c.Allocations), func(x api.Allocation) bool { return x.Name == n && x.Address == address }) {
			out = append(out, n)
		}
	}
	return out
}

// only reports whether l has nothing but names.
func only(l *[]string, names []string) bool {
	return len(model.List(l)) > 0 && !slices.ContainsFunc(*l, func(s string) bool { return !slices.Contains(names, s) })
}

func sentTo(p api.Policy, names []string) bool {
	return p.SendTo != nil && slices.Contains(names, model.Str(p.SendTo.Address))
}

// clean takes out of c what only served the container or virtual machine called name,
// which is in before and no longer in c.
func clean(c *model.Config, before model.Config, name string) {
	gone := With(before, name)
	if len(gone) > 1 {
		c.Containers = model.Ptr(slices.DeleteFunc(slices.Clone(model.Containers(*c)), func(x api.Container) bool { return slices.Contains(gone, x.Name) }))
	}
	if len(model.Containers(*c)) == 0 {
		c.Containers = nil
	}
	if len(model.Machines(*c)) == 0 {
		c.VirtualMachines = nil
	}
	unschedule(c, gone)
	own := objects(before, name)
	has := func(suffix string, to func(api.SendTo) *string) bool {
		return slices.ContainsFunc(before.Policies, func(p api.Policy) bool {
			return p.SendTo != nil && slices.Contains(append([]string{name}, own...), model.Str(to(*p.SendTo))) && slices.Equal(model.List(p.Destinations), []string{name + suffix})
		})
	}
	fronted := has(frontSuffix, func(t api.SendTo) *string { return t.Address })
	published := has(webSuffix, func(t api.SendTo) *string { return t.Pool })
	unpublish(c, name)
	c.Policies = slices.DeleteFunc(slices.Clone(c.Policies), func(p api.Policy) bool {
		return only(p.Destinations, own) || only(p.Sources, own) || sentTo(p, own)
	})
	for i, p := range c.Policies {
		for _, l := range []**[]string{&p.Sources, &p.Destinations} {
			if left := slices.DeleteFunc(slices.Clone(model.List(*l)), func(s string) bool { return slices.Contains(own, s) }); len(left) < len(model.List(*l)) {
				*l = &left
			}
		}
		c.Policies[i] = p
	}
	if hosts := slices.DeleteFunc(slices.Clone(model.List(c.Dns.Hosts)), func(h api.DnsHost) bool { return slices.Contains(own, h.Address) }); len(hosts) == 0 {
		c.Dns.Hosts = nil
	} else {
		c.Dns.Hosts = &hosts
	}
	l := slices.Clone(model.Containers(*c))
	for i, x := range l {
		if left := slices.DeleteFunc(slices.Clone(model.List(x.Hosts)), func(h api.ContainerHost) bool { return slices.Contains(own, h.Address) }); len(left) == 0 {
			l[i].Hosts = nil
		} else {
			l[i].Hosts = &left
		}
	}
	if len(l) > 0 {
		c.Containers = &l
	}
	try := func(change func(*model.Config)) { attempt(c, change) }
	if fronted {
		try(func(n *model.Config) { takeAddress(n, name+frontSuffix) })
	}
	if published {
		try(func(n *model.Config) { takeAddress(n, name+webSuffix) })
	}
	for _, p := range gone {
		for _, o := range objects(before, p) {
			try(func(n *model.Config) { forget(n, o) })
			try(func(n *model.Config) {
				n.Addresses = slices.DeleteFunc(slices.Clone(n.Addresses), func(x api.Address) bool { return x.Name == o })
			})
		}
	}
	for _, protocol := range []string{"-tcp", "-udp"} {
		try(func(n *model.Config) {
			n.Services = slices.DeleteFunc(slices.Clone(n.Services), func(x api.Service) bool { return x.Name == name+protocol })
		})
	}
	dropEmpty(c)
}

// dropEmpty takes away the networks that the firewall made for apps and that have none left.
func dropEmpty(c *model.Config) {
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeBridge && model.Str(i.Description) == appsDescription && len(model.List(i.Members)) == 0 &&
			!slices.ContainsFunc(places(*c), func(x place) bool { return x.iface == i.Name }) {
			attempt(c, func(n *model.Config) { dropNetwork(n, i.Name) })
		}
	}
}

// unschedule takes names out of the schedules for backups. One that was only there for
// them goes too, because without a name it would back up everything. What it stored stays.
func unschedule(c *model.Config, names []string) {
	if len(model.WorkloadSchedules(*c)) == 0 {
		return
	}
	w := *c.WorkloadBackup
	var left []api.WorkloadBackupSchedule
	for _, s := range *w.Schedules {
		named := len(model.List(s.Containers)) + len(model.List(s.VirtualMachines))
		for _, l := range []**[]string{&s.Containers, &s.VirtualMachines} {
			if *l != nil {
				*l = model.Ptr(slices.DeleteFunc(slices.Clone(**l), func(n string) bool {
					return slices.Contains(names, n) && !slices.ContainsFunc(places(*c), func(x place) bool { return x.name == n })
				}))
			}
			if len(model.List(*l)) == 0 {
				*l = nil
			}
		}
		if named == 0 || s.Containers != nil || s.VirtualMachines != nil {
			left = append(left, s)
		}
	}
	if w.Schedules = nil; len(left) > 0 {
		w.Schedules = &left
	}
	c.WorkloadBackup = &w
}

// dropNetwork takes away what network made under name.
func dropNetwork(c *model.Config, name string) {
	c.Interfaces = slices.DeleteFunc(slices.Clone(c.Interfaces), func(x api.Interface) bool { return x.Name == name })
	c.Zones = slices.DeleteFunc(slices.Clone(c.Zones), func(x api.Zone) bool {
		return x.Name == name && slices.Equal(x.Interfaces, []string{name})
	})
	c.Policies = slices.DeleteFunc(slices.Clone(c.Policies), func(p api.Policy) bool { return p.From == name && p.Name == name+"-to-"+p.To })
	if l := slices.DeleteFunc(slices.Clone(model.List(c.Standards)), func(x api.Standard) bool { return model.Str(x.From) == name && x.Name == name+"-to-"+x.To }); len(l) == 0 {
		c.Standards = nil
	} else {
		c.Standards = &l
	}
	if l := slices.DeleteFunc(slices.Clone(model.List(c.Subnets)), func(x api.Subnet) bool { return x.Name == name }); len(l) == 0 {
		c.Subnets = nil
	} else {
		c.Subnets = &l
	}
}

// move lets the address plan, the objects and the policies of a container or virtual
// machine follow it from old to now.
func move(c *model.Config, before model.Config, old, now place, s Surroundings) {
	e := model.Effective(*c)
	i, ok := model.FindInterface(e, now.iface)
	if !ok {
		return // not chosen yet, and then it moves again
	}
	// Under its first name the plan also knows one whose address is asked for right now.
	own := ""
	for _, n := range append(objects(before, old.name), old.name) {
		if own == "" && named(*c, n) && !slices.ContainsFunc(places(*c), func(x place) bool { return x.address == n && (x.name != now.name || x.machine != now.machine) }) {
			own = n
		}
	}
	address := now.address
	if now.iface != old.iface && (address == old.address || address == addressOf(model.Effective(before), old.name)) {
		// Only the interface is another one. An address of the earlier network does not
		// fit there.
		was, _ := model.FindInterface(model.Effective(before), old.iface)
		a, err := netip.ParseAddr(addressOf(model.Effective(before), old.name))
		in := func(i api.Interface) bool {
			return slices.ContainsFunc(networks(i), func(p netip.Prefix) bool { return p.Contains(a) })
		}
		if err == nil && in(was) && !in(i) {
			address = Auto
		}
	}
	var ip netip.Addr
	if address == Auto {
		if !joins(i, now.machine) || len(networks(i)) == 0 || own == "" || mayGive(e, i, s) != nil {
			setAddress(c, now, Auto)
		} else if l, err := free(e, i, "", 1, s); err == nil {
			ip = l[0]
		}
	} else if a, err := netip.ParseAddr(address); err == nil {
		ip = a
	}
	if own != "" && ip.IsValid() {
		a := rewrite(c, own, now.iface, ip)
		if old.address == own && named(*c, own) {
			a = own // it was entered by name before
		}
		setAddress(c, now, a)
	}
	names := []string{now.name}
	if own != "" && own != now.name {
		names = append(names, own)
	}
	if now.iface != old.iface {
		follow(c, before, names, old, now)
	}
}

// rewrite gives the object or planned address own the address ip on iface, and returns
// what to enter where the address is used.
func rewrite(c *model.Config, own, iface string, ip netip.Addr) string {
	if n := slices.IndexFunc(c.Addresses, func(x api.Address) bool { return x.Name == own }); n >= 0 {
		c.Addresses = slices.Clone(c.Addresses)
		c.Addresses[n].Values = &[]string{ip.String()}
		return ip.String()
	}
	n := slices.IndexFunc(model.List(c.Allocations), func(x api.Allocation) bool { return x.Name == own })
	if n < 0 {
		return ip.String() // a subnet
	}
	x := (*c.Allocations)[n]
	if subnet, ok := subnetOf(*c, model.VrfOf(*c)[iface], ip); ok {
		x.Subnet, x.Address = subnet, ip.String()
		l := slices.Clone(*c.Allocations)
		l[n], c.Allocations = x, &l
		return own
	}
	// The plan does not know this network. What names the address needs an object then.
	forget(c, own)
	c.Addresses = append(slices.Clone(c.Addresses), api.Address{Name: own, Type: api.AddressTypeStatic, Description: x.Description, Values: &[]string{ip.String()}})
	return ip.String()
}

func setAddress(c *model.Config, x place, address string) {
	if x.machine {
		l := slices.Clone(model.Machines(*c))
		for i := range l {
			if l[i].Name == x.name {
				l[i].Address = address
			}
		}
		c.VirtualMachines = &l
		return
	}
	l := slices.Clone(model.Containers(*c))
	for i := range l {
		if l[i].Name == x.name {
			l[i].Address = address
		}
	}
	c.Containers = &l
}

// follow lets policies lead to another interface.
func follow(c *model.Config, before model.Config, names []string, old, now place) {
	from, to := zoneOf(before, old.iface), zoneOf(*c, now.iface)
	if from == "" || to == "" {
		return
	}
	// A machine has its whole address in the new network, so the firewall no longer
	// forwards ports to it from an address of its own. What somebody forwards from the
	// internet stays.
	internet, direct := outside(before), false
	front := now.name + frontSuffix
	c.Policies = slices.Clone(c.Policies)
	for n, p := range c.Policies {
		made := strings.HasSuffix(p.Name, "-to-"+now.name) || strings.HasSuffix(p.Name, "-to-"+old.name)
		if now.machine && made && sentTo(p, names) && !internet[p.From] && (len(model.List(p.Destinations)) == 0 || only(p.Destinations, []string{front})) {
			p.Destinations, p.SendTo, direct = &[]string{*p.SendTo.Address}, nil, true
		}
		if p.To == from && (only(p.Destinations, names) || sentTo(p, names) || p.SendTo != nil && model.Str(p.SendTo.Pool) == now.name) {
			p.To = to
		}
		if p.From == from && only(p.Sources, names) {
			p.From = to
		}
		c.Policies[n] = p
	}
	if direct {
		if x := slices.IndexFunc(model.Machines(*c), func(x api.VirtualMachine) bool { return x.Name == now.name }); x >= 0 {
			if a, ok := Find(model.Str(model.Machines(*c)[x].App)); ok {
				c.Services = slices.Clone(c.Services)
				for n, s := range c.Services {
					if l := a.ports(string(s.Protocol)); s.Name == now.name+"-"+string(s.Protocol) && len(l) > 0 {
						c.Services[n].Ports = &l
					}
				}
			}
		}
		attempt(c, func(n *model.Config) { takeAddress(n, front) })
	}
	// Devices in the same network reach it without the firewall.
	c.Policies = slices.DeleteFunc(c.Policies, func(p api.Policy) bool {
		return p.From == to && p.To == to && p.SendTo == nil && only(p.Destinations, names) && slices.Contains([]string{to + "-to-" + now.name, to + "-to-" + old.name}, p.Name)
	})
}
