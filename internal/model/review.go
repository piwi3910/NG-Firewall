package model

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// Usable reports whether an interface gets an address, as far as the
// configuration tells, and so can have traffic for the firewall.
func Usable(c Config, name string) bool {
	for _, i := range c.Interfaces {
		if i.Name != name {
			continue
		}
		switch i.Type {
		case api.InterfaceTypeWifi:
			if i.Wifi == nil || i.Wifi.Role == nil {
				return false // off
			}
		case api.InterfaceTypeEthernet, api.InterfaceTypeVlan, api.InterfaceTypeBond, api.InterfaceTypeBridge:
		default:
			return true // gets its address when it connects
		}
		return i.Mode != api.InterfaceModeNone || IPv6Mode(i) != api.InterfaceIpv6ModeOff
	}
	return true // made by a feature, such as a VPN
}

// This file answers questions about a configuration for the security check.

// WithSets returns c with the policies of rule sets in place of the policies
// that apply them. Those have a name like APPLYING.RULE. Policies have the
// settings of their reverse proxy.
func WithSets(c Config) Config { return withProxies(withSets(c)) }

// InternetZones lists the zones where the internet comes in, as far as the
// configuration tells.
func InternetZones(c Config) []string {
	c = effective(c)
	said := map[string]bool{}
	if t := c.ThreatBlocking; t != nil {
		for _, z := range List(t.Zones) {
			said[z] = true
		}
	}
	if b := c.BlockAttackers; b != nil {
		for _, z := range List(b.Zones) {
			said[z] = true
		}
	}
	ports := map[string]bool{}
	if c.Sdwan != nil {
		for _, l := range List(c.Sdwan.Lines) {
			ports[l.Interface] = true
		}
	}
	for _, r := range c.Routes {
		if p, err := netip.ParsePrefix(r.Destination); err != nil || p.Bits() != 0 {
			continue
		}
		if i := Str(r.Interface); i != "" {
			ports[i] = true
		} else if gw, err := netip.ParseAddr(r.Gateway); err == nil {
			ports[GatewayInterface(c, gw)] = true
		}
	}
	inUse := 0
	for _, z := range c.Zones {
		if len(z.Interfaces) > 0 {
			inUse++
		}
	}
	for _, i := range c.Interfaces {
		switch i.Type {
		case api.InterfaceTypePppoe, api.InterfaceTypeMobile, api.InterfaceTypeDslite, api.InterfaceTypeMapE, api.InterfaceTypeMapT, api.InterfaceTypeN6rd:
			ports[i.Name] = true
		case api.InterfaceTypeEthernet, api.InterfaceTypeWifi, api.InterfaceTypeVlan, api.InterfaceTypeBond, api.InterfaceTypeBridge:
			// A firewall with one network can get its own address from another router.
			if i.Mode == api.InterfaceModeDhcp && inUse > 1 {
				ports[i.Name] = true
			}
			for _, a := range List(i.Addresses) {
				if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() && !p.Addr().IsPrivate() && !sharedByCarrier.Contains(p.Addr()) {
					ports[i.Name] = true
				}
			}
		}
	}
	for _, d := range c.Dhcp {
		delete(ports, d.Interface) // who hands out addresses there is not a customer of it
	}
	var out []string
	for _, z := range c.Zones {
		if said[z.Name] || slices.ContainsFunc(z.Interfaces, func(i string) bool { return ports[i] }) {
			out = append(out, z.Name)
		}
	}
	return out
}

// FromOutside reports whether the internet can reach an address by itself.
// Private addresses and those that a provider shares between customers need
// another router that passes the traffic on.
func FromOutside(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !sharedByCarrier.Contains(a)
}

var sharedByCarrier = netip.MustParsePrefix("100.64.0.0/10")

// Ports is what a list of services stands for: ports from and to, by protocol.
// A protocol that is there without ports means all of it.
type Ports map[api.ServiceProtocol][][2]int

// PortsOf looks up services, also those in groups and those that every
// firewall knows. An empty list means any traffic, which is nil.
func PortsOf(c Config, services []string) Ports {
	if len(services) == 0 {
		return nil
	}
	all := byName(withServices(c).Services, func(s api.Service) string { return s.Name })
	out := Ports{}
	seen := map[string]bool{}
	var add func(string)
	add = func(name string) {
		s, ok := all[name]
		if !ok || seen[name] {
			return
		}
		seen[name] = true
		for _, m := range List(s.Members) {
			add(m)
		}
		if s.Protocol == api.ServiceProtocolGroup {
			return
		}
		if len(List(s.Ports)) == 0 {
			out[s.Protocol] = append(out[s.Protocol], [2]int{0, 65535})
		}
		for _, p := range List(s.Ports) {
			if from, to, err := PortRange(p); err == nil {
				out[s.Protocol] = append(out[s.Protocol], [2]int{from, to})
			}
		}
	}
	for _, s := range services {
		add(s)
	}
	for k, l := range out {
		slices.SortFunc(l, func(a, b [2]int) int { return a[0] - b[0] })
		joined := l[:1]
		for _, r := range l[1:] {
			if last := &joined[len(joined)-1]; r[0] <= last[1]+1 {
				last[1] = max(last[1], r[1])
			} else {
				joined = append(joined, r)
			}
		}
		out[k] = joined
	}
	return out
}

// Has reports whether p includes a port.
func (p Ports) Has(protocol api.ServiceProtocol, port int) bool {
	return p == nil || slices.ContainsFunc(p[protocol], func(r [2]int) bool { return r[0] <= port && port <= r[1] })
}

// Holds reports whether everything in q is in p too.
func (p Ports) Holds(q Ports) bool {
	if p == nil {
		return true
	}
	if q == nil {
		return false
	}
	for k, l := range q {
		for _, r := range l {
			if !slices.ContainsFunc(p[k], func(o [2]int) bool { return o[0] <= r[0] && r[1] <= o[1] }) {
				return false
			}
		}
	}
	return true
}

// Meets reports whether p and q have something in common.
func (p Ports) Meets(q Ports) bool {
	if p == nil || q == nil {
		return true
	}
	for k, l := range q {
		for _, r := range l {
			if slices.ContainsFunc(p[k], func(o [2]int) bool { return o[0] <= r[1] && r[0] <= o[1] }) {
				return true
			}
		}
	}
	return false
}

// Addresses is what a list of address objects stands for. Objects whose
// contents change by themselves only have their names.
type Addresses struct {
	Any    bool
	Names  map[string]bool
	Ranges []ipset.Range
}

// AddressesOf looks up address objects, also those in groups.
func AddressesOf(c Config, names []string) Addresses {
	if len(names) == 0 {
		return Addresses{Any: true}
	}
	objects := objectsOf(c)
	out := Addresses{Names: map[string]bool{}}
	seen := map[string]bool{}
	var add func(string)
	add = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		switch a := objects[name]; a.Type {
		case api.AddressTypeStatic:
			for _, s := range List(a.Values) {
				if r, err := ipset.Parse(s); err == nil {
					out.Ranges = append(out.Ranges, r)
				}
			}
		case api.AddressTypeGroup:
			for _, m := range List(a.Members) {
				add(m)
			}
		default:
			out.Names[name] = true
		}
	}
	for _, n := range names {
		add(n)
	}
	out.Ranges = ipset.Merge(out.Ranges)
	return out
}

// Holds reports whether everything in b is surely in a too.
func (a Addresses) Holds(b Addresses) bool {
	if a.Any {
		return true
	}
	if b.Any || len(b.Names)+len(b.Ranges) == 0 {
		return false
	}
	for n := range b.Names {
		if !a.Names[n] {
			return false
		}
	}
	return len(ipset.Subtract(b.Ranges, a.Ranges)) == 0
}

// Meets reports whether a and b can have an address in common.
func (a Addresses) Meets(b Addresses) bool {
	if a.Any || b.Any || len(a.Names)+len(b.Names) > 0 {
		return true
	}
	rest := ipset.Subtract(a.Ranges, b.Ranges)
	return !slices.Equal(rest, a.Ranges)
}

// Unused lists the entries of collections that nothing in c names, by
// collection.
func Unused(c Config, collections ...string) map[string][]string {
	t := toMap(c)
	named := map[string]map[string]bool{}
	note := func(n *schema.Node, v string) {
		for _, r := range n.Refs {
			if named[r] == nil {
				named[r] = map[string]bool{}
			}
			named[r][v] = true
		}
	}
	var walk func(n *schema.Node, at map[string]any)
	walk = func(n *schema.Node, at map[string]any) {
		for _, x := range n.Children {
			switch v := at[x.JSON].(type) {
			case string:
				note(x, v)
			case map[string]any:
				walk(x, v)
			case []any:
				for _, e := range v {
					switch e := e.(type) {
					case string:
						note(x, e)
					case map[string]any:
						walk(x, e)
					}
				}
			}
		}
	}
	walk(schema.Root, t)
	out := map[string][]string{}
	for _, coll := range collections {
		n, l := listOf(schema.Root, t, coll)
		for _, x := range l {
			m, _ := x.(map[string]any)
			if name, _ := m[n.Key].(string); name != "" && !named[coll][name] {
				out[coll] = append(out[coll], name)
			}
		}
	}
	return out
}

// ServiceOfPort finds the service that is just one port, such as tcp 443.
func ServiceOfPort(c Config, port string) (string, bool) {
	protocol, number, _ := strings.Cut(strings.ToLower(port), " ")
	if n, err := strconv.Atoi(number); err != nil || n < 1 || n > 65535 {
		return "", false
	}
	for _, s := range withServices(c).Services {
		if string(s.Protocol) == protocol && slices.Equal(List(s.Ports), []string{number}) {
			return s.Name, true
		}
	}
	return "", false
}

var findingRE = regexp.MustCompile(`^[a-z][a-z-]{0,40}(/[A-Za-z0-9_.@-]{1,100})?$`)

func (v *checker) securityCheck() {
	if v.c.SecurityCheck == nil {
		return
	}
	seen := map[string]bool{}
	for _, a := range List(v.c.SecurityCheck.Accepted) {
		p := at("securityCheck", "accepted", a.Finding)
		if !findingRE.MatchString(a.Finding) {
			v.add(p, "Use the name that show security-check gives, such as unused/old-camera")
		}
		if seen[a.Finding] {
			v.add(p, "%q is accepted twice", a.Finding)
		}
		seen[a.Finding] = true
	}
}
