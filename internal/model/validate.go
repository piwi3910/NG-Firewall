package model

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

var (
	nameRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,30}$`)
	ifaceRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)
	labelRE = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)
)

// HostName reports whether s is a valid DNS name.
func HostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// PortRange reads "443" or "8000-8100".
func PortRange(s string) (from, to int, err error) {
	a, b, isRange := strings.Cut(strings.TrimSpace(s), "-")
	if !isRange {
		b = a
	}
	from, err1 := strconv.Atoi(a)
	to, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || from < 1 || to > 65535 || from > to {
		return 0, 0, fmt.Errorf("%q is not a port or port range", s)
	}
	return from, to, nil
}

// ForwardPorts lists the ports and ranges of a port forward, also when it names
// a service object.
func ForwardPorts(c Config, r api.DestinationNat) ([]string, error) {
	if !Made(r.Port) && !nameRE.MatchString(r.Port) || strings.Trim(r.Port, "0123456789-") == "" {
		from, to, err := PortRange(r.Port)
		if err != nil {
			return nil, err
		}
		if from == to {
			return []string{strconv.Itoa(from)}, nil
		}
		return []string{fmt.Sprintf("%d-%d", from, to)}, nil
	}
	services := withServices(c).Services
	find := func(name string) (api.Service, bool) {
		i := slices.IndexFunc(services, func(s api.Service) bool { return s.Name == name })
		if i < 0 {
			return api.Service{}, false
		}
		return services[i], true
	}
	if s, ok := find(r.Port); ok {
		// Of a service with two protocols, such as dns, take the one of the port forward.
		if s.Protocol == api.ServiceProtocolGroup {
			if part, ok := find(s.Name + "-" + string(r.Protocol)); ok && slices.Contains(List(s.Members), part.Name) {
				s = part
			}
		}
		if string(s.Protocol) != string(r.Protocol) || len(List(s.Ports)) == 0 {
			return nil, fmt.Errorf("%s is not a %s service with ports", r.Port, r.Protocol)
		}
		return *s.Ports, nil
	}
	return nil, fmt.Errorf("%q is not a port, a port range or a service object", r.Port)
}

// Forwards reports whether a port forward takes traffic to a port.
func Forwards(c Config, r api.DestinationNat, port int) bool {
	ports, _ := ForwardPorts(c, r)
	return slices.ContainsFunc(ports, func(s string) bool {
		from, to, err := PortRange(s)
		return err == nil && from <= port && port <= to
	})
}

type checker struct {
	c        Config // what the features see
	raw      Config // what people entered
	problems []api.Problem
}

func (v *checker) add(path []string, format string, args ...any) {
	v.problems = append(v.problems, api.Problem{Path: path, Message: fmt.Sprintf(format, args...)})
}

func at(p ...string) []string { return p }

// madeIn are the parts in which this software makes entries of its own, see
// Made. Checker.names refuses such names where a person gave them.
var madeIn = []string{"addresses", "services", "policies", "sourceNat", "destinationNat", "policyRoutes", "publishedServices"}

var madeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*([/.][A-Za-z0-9_-]+)+$`)

// keys checks that every entry of a collection has a unique, valid key.
func keys[T any](v *checker, coll string, items []T, key func(T) string, re *regexp.Regexp, rule string) map[string]T {
	seen := map[string]T{}
	for _, it := range items {
		k := key(it)
		if re != nil && !re.MatchString(k) && !(slices.Contains(madeIn, coll) && madeRE.MatchString(k)) {
			v.add(at(coll, k), "%q is not a valid name. %s", k, rule)
		}
		if _, dup := seen[k]; dup {
			v.add(at(coll, k), "%q is used twice", k)
		}
		seen[k] = it
	}
	return seen
}

const nameRule = "Use up to 31 letters, digits, dashes and underscores, starting with a letter"

// features check the parts of the configuration that have their own file.
var features = []func(v *checker){
	(*checker).tags,
	(*checker).times,
	(*checker).vpn,
	(*checker).access,
	(*checker).monitoring,
	(*checker).watchdog,
	(*checker).workloadBackup,
	(*checker).hostDevices,
	(*checker).virtualFunctions,
	(*checker).bastion,
	(*checker).portal,
	(*checker).radius,
	(*checker).radiusServers,
	(*checker).aiGateway,
	(*checker).bonds,
	(*checker).prefixes,
	(*checker).shaping,
	(*checker).bandwidths,
	(*checker).deviceDetection,
	(*checker).lldp,
	(*checker).spanningTree,
	(*checker).controllers,
	(*checker).ups,
	(*checker).time,
	(*checker).mobile,
	(*checker).wifi,
	(*checker).dhcpExtras,
	(*checker).dnsExtras,
	(*checker).dynamicDns,
	(*checker).multicast,
	(*checker).nat64,
	(*checker).alerts,
	(*checker).notificationRules,
	(*checker).backups,
	(*checker).internetLines,
	(*checker).ips,
	(*checker).dnsFilter,
	(*checker).decryption,
	(*checker).antivirus,
	(*checker).proxyServer,
	(*checker).aiPolicies,
	(*checker).tenantRestrictions,
	(*checker).guests,
	(*checker).quarantine,
	(*checker).decoy,
	(*checker).behaviour,
	(*checker).incidents,
	(*checker).blockAttackers,
	(*checker).apps,
	(*checker).webFilters,
	(*checker).fileTypes,
	(*checker).domainLists,
	(*checker).containers,
	(*checker).kubernetes,
	(*checker).machines,
	(*checker).storage,
	(*checker).published,
	(*checker).webInterface,
	(*checker).assistant,
	(*checker).webFirewall,
	(*checker).visitors,
	(*checker).telemetry,
	(*checker).reporting,
	(*checker).vrfs,
	(*checker).vrfNat,
	(*checker).vrfServices,
	(*checker).policyRoutes,
	(*checker).sdwan,
	(*checker).acceleration,
	(*checker).routing,
	(*checker).evpn,
	(*checker).central,
	(*checker).cluster,
	(*checker).threats,
	(*checker).updates,
	(*checker).plan,
	(*checker).securityCheck,
}

// Validate lists everything that prevents c from being committed. What is off must be
// right too, so that it can be turned on at any time, also by an action. And what is left
// must work without it.
func Validate(c Config) []api.Problem {
	out := validate(c, withDecoys(complete(c)))
	off := switchedOff(c)
	for _, a := range List(c.Actions) {
		if v := (&checker{c: c}); Switches(a) {
			v.turns(c, a)
			out = append(out, v.problems...)
		}
	}
	if len(off) == 0 {
		return out
	}
	if l := Str(Cluster(c).Link); l != "" && InterfaceOff(c, l) {
		out = append(out, api.Problem{Path: at("cluster", "link"), Message: l + " is turned off, but the members of the cluster talk over it"})
	}
	for _, p := range validate(withoutOff(c), Effective(c)) {
		p.Message = becauseOff(p.Message, off)
		if !slices.ContainsFunc(out, func(o api.Problem) bool { return slices.Equal(o.Path, p.Path) }) {
			out = append(out, p)
		}
	}
	return out
}

// validate checks c, which is what the features see of raw.
func validate(raw, c Config) []api.Problem {
	v := &checker{c: c, raw: raw, problems: []api.Problem{}}
	v.names(raw)
	if z := Str(c.System.Timezone); z != "" && !timezone(z) {
		v.add(at("system", "timezone"), "%q is not a time zone, such as Europe/Brussels", z)
	}
	if !labelRE.MatchString(c.System.Hostname) {
		v.add(at("system", "hostname"), "The host name may only have letters, digits and dashes")
	}
	ifaces := keys(v, "interfaces", c.Interfaces, func(i api.Interface) string { return i.Name }, ifaceRE,
		"Use up to 15 letters, digits, dots, dashes and underscores, starting with a letter")
	zones := keys(v, "zones", c.Zones, func(z api.Zone) string { return z.Name }, nameRE, nameRule)
	addrs := keys(v, "addresses", c.Addresses, func(a api.Address) string { return a.Name }, nameRE, nameRule)
	svcs := keys(v, "services", c.Services, func(s api.Service) string { return s.Name }, nameRE, nameRule)
	keys(v, "policies", c.Policies, func(p api.Policy) string { return p.Name }, nameRE, nameRule)
	keys(v, "sourceNat", c.SourceNat, func(p api.SourceNat) string { return p.Name }, nameRE, nameRule)
	keys(v, "destinationNat", c.DestinationNat, func(p api.DestinationNat) string { return p.Name }, nameRE, nameRule)
	keys(v, "routes", c.Routes, func(r api.Route) string { return r.Destination }, nil, "")
	keys(v, "dhcp", c.Dhcp, func(d api.DhcpServer) string { return d.Interface }, nil, "")

	if where := controlChar(withoutFiles(c)); where != "" {
		v.add(at(where), "Line breaks and other control characters are not allowed")
	}
	v.interfaces(ifaces)
	v.zones(ifaces)
	v.addresses(addrs, ifaces)
	v.services(svcs)
	v.policies(zones, addrs, svcs)
	v.nat(zones, addrs, svcs)
	v.staticRoutes("", c.Routes, addrs, at("routes"))
	v.dhcp(ifaces)
	v.dnsAndNtp()
	for _, f := range features {
		f(v)
	}
	v.unsuited(raw)
	v.unified(raw)
	out := []api.Problem{}
	for _, p := range v.problems {
		p.Path = entered(raw, p.Path)
		if !slices.ContainsFunc(out, func(o api.Problem) bool { return o.Message == p.Message && slices.Equal(o.Path, p.Path) }) {
			out = append(out, p)
		}
	}
	return out
}

// names refuses names that only this software makes, see Made.
func (v *checker) names(c Config) {
	check := func(coll, name string) {
		if Made(name) {
			v.add(at(coll, name), "%q is not a valid name. %s", name, nameRule)
		}
	}
	for _, x := range c.Addresses {
		check("addresses", x.Name)
	}
	for _, x := range c.Services {
		check("services", x.Name)
	}
	for _, x := range c.Policies {
		check("policies", x.Name)
	}
	for _, x := range c.SourceNat {
		check("sourceNat", x.Name)
	}
	for _, x := range c.DestinationNat {
		check("destinationNat", x.Name)
	}
	for _, x := range List(c.PolicyRoutes) {
		check("policyRoutes", x.Name)
	}
	for _, x := range List(c.PublishedServices) {
		check("publishedServices", x.Name)
	}
}

// withoutFiles is c as a map, without the values that are whole files with line
// breaks: certificates, the keys that some DNS providers give out, zone files, what a
// virtual machine does at its first start, and the scripts and files of containers.
func withoutFiles(c Config) map[string]any {
	c.Certificates = Ptr(slices.Clone(List(c.Certificates)))
	for i := range *c.Certificates {
		(*c.Certificates)[i].Chain, (*c.Certificates)[i].Key = nil, nil
	}
	c.Authorities = Ptr(slices.Clone(List(c.Authorities)))
	for i := range *c.Authorities {
		(*c.Authorities)[i].Chain, (*c.Authorities)[i].Key = nil, nil
	}
	c.DnsAccounts = Ptr(slices.Clone(List(c.DnsAccounts)))
	for i := range *c.DnsAccounts {
		(*c.DnsAccounts)[i].Settings = nil // reach the provider's program as they are, checked in dnsAccount
	}
	c.VirtualMachines = Ptr(slices.Clone(List(c.VirtualMachines)))
	for i := range *c.VirtualMachines {
		(*c.VirtualMachines)[i].Setup = nil // checked in firstStart
	}
	c.Containers = Ptr(slices.Clone(List(c.Containers)))
	for i := range *c.Containers {
		// These reach Kubernetes as they are, checked in program.
		x := &(*c.Containers)[i]
		x.Command, x.Arguments, x.Environment, x.Files = nil, nil, namesOnly(x.Environment), pathsOnly(x.Files)
		x.Companions = Ptr(slices.Clone(List(x.Companions)))
		for j := range *x.Companions {
			y := &(*x.Companions)[j]
			y.Command, y.Arguments, y.Environment, y.Files = nil, nil, namesOnly(y.Environment), pathsOnly(y.Files)
		}
	}
	if c.DnsFilter != nil && c.DnsFilter.Hosted != nil {
		f := *c.DnsFilter
		f.Hosted = Ptr(slices.Clone(*f.Hosted))
		for i := range *f.Hosted {
			(*f.Hosted)[i].File = nil // checked in dnsHosted
		}
		c.DnsFilter = &f
	}
	c.Interfaces = slices.Clone(c.Interfaces)
	for i := range c.Interfaces {
		if o := c.Interfaces[i].Openvpn; o != nil { // checked in openvpn
			s := *o
			s.SharedKey, s.Authority, s.Certificate, s.PrivateKey = nil, nil, nil, nil
			c.Interfaces[i].Openvpn = &s
		}
	}
	c.ReverseProxies = Ptr(slices.Clone(List(c.ReverseProxies)))
	for i, r := range *c.ReverseProxies { // checked in website
		if r.Tls != nil {
			t := *r.Tls
			t.ClientAuthorityCertificates = nil
			(*c.ReverseProxies)[i].Tls = &t
		}
		if r.Routes != nil {
			routes := slices.Clone(*r.Routes)
			for j := range routes {
				routes[j].Text = nil
			}
			(*c.ReverseProxies)[i].Routes = &routes
		}
	}
	return toMap(c)
}

// controlChar finds the top-level part of v with a control character in it.
func controlChar(v map[string]any) string {
	var has func(any) bool
	has = func(v any) bool {
		switch v := v.(type) {
		case string:
			return strings.ContainsFunc(v, unicode.IsControl)
		case []any:
			return slices.ContainsFunc(v, has)
		case map[string]any:
			for _, e := range v {
				if has(e) {
					return true
				}
			}
		}
		return false
	}
	for k, e := range v {
		if has(e) {
			return k
		}
	}
	return ""
}

func ref[T any](v *checker, known map[string]T, kind, name string, path []string) {
	if name == "" {
		v.add(path, "Choose a %s", kind)
	} else if _, ok := known[name]; !ok {
		v.add(path, "There is no %s named %q", kind, name)
	}
}

func refs[T any](v *checker, known map[string]T, kind string, names []string, path []string) {
	for i, n := range names {
		ref(v, known, kind, n, path)
		if slices.Contains(names[:i], n) {
			v.add(path, "%q is listed twice", n)
		}
	}
}

// KernelDevice tells whether Linux made an interface by itself. These exist as
// soon as it can do tunnels, carry nothing and cannot be set up or removed.
func KernelDevice(name string) bool {
	return slices.Contains([]string{"gre0", "gretap0", "erspan0", "tunl0", "sit0", "ip6gre0", "ip6tnl0", "ip_vti0", "ip6_vti0"}, name)
}

func (v *checker) interfaces(ifaces map[string]api.Interface) {
	bridgeOf := map[string]string{}
	vlans := map[string]string{}
	pppoeOn := map[string]string{}
	type network struct {
		iface  string
		prefix netip.Prefix
	}
	var nets []network
	vrfOf := VrfOf(v.c)
	for _, i := range v.c.Interfaces {
		p := func(f string) []string { return at("interfaces", i.Name, f) }
		off := InterfaceOff(v.c, i.Name) // another one can have its network meanwhile
		if KernelDevice(i.Name) {
			v.add(at("interfaces", i.Name), "Linux uses the name %q itself. Choose another one, such as %s1", i.Name, strings.TrimSuffix(i.Name, "0"))
		}
		if slices.Contains([]string{"lo", "all", "default"}, i.Name) {
			v.add(at("interfaces", i.Name), "%q is reserved", i.Name)
		}
		if strings.HasPrefix(i.Name, ClusterDevice) {
			v.add(at("interfaces", i.Name), "Names that start with %s are for clusters. Choose another", ClusterDevice)
		}
		v.addressing(i)
		if i.Mtu != nil && (*i.Mtu < 1280 || *i.Mtu > 9216) {
			v.add(p("mtu"), "The MTU must be between 1280 and 9216")
		}
		if i.FlowControl != nil && i.Type != api.InterfaceTypeEthernet {
			v.add(p("flowControl"), "Flow control is negotiated on the cable, so only a physical port has it")
		}
		if i.Xdp != nil && i.Type != api.InterfaceTypeEthernet {
			v.add(p("xdp"), "XDP runs in the driver of a network card, so only a physical port has it")
		}
		if n := i.VirtualFunctions; n != nil && *n != 0 {
			if i.Type != api.InterfaceTypeEthernet {
				v.add(p("virtualFunctions"), "Only a network card can make virtual functions, so only a physical port has them")
			} else if *n < 0 || *n > 256 {
				v.add(p("virtualFunctions"), "There can be 0 to 256 virtual functions")
			}
		}
		needParent := i.Type == api.InterfaceTypeVlan || i.Type == api.InterfaceTypePppoe
		if needParent {
			ref(v, ifaces, "parent interface", Str(i.Parent), p("parent"))
			if x, ok := ifaces[Str(i.Parent)]; ok && !CarriesEthernet(x.Type) {
				v.add(p("parent"), "%s carries only IP, not other interfaces", x.Name)
			}
		} else if i.Type == api.InterfaceTypeWifi && Str(i.Parent) != "" {
			ref(v, ifaces, "Wi-Fi card", *i.Parent, p("parent"))
		} else if Str(i.Parent) != "" {
			v.add(p("parent"), "Only VLAN, PPPoE and Wi-Fi interfaces have a parent")
		}
		if i.Type != api.InterfaceTypeVlan && i.VlanId != nil {
			v.add(p("vlanId"), "Only VLAN interfaces have a VLAN number")
		}
		if i.Type != api.InterfaceTypeBridge && i.Type != api.InterfaceTypeBond && len(List(i.Members)) > 0 {
			v.add(p("members"), "Only bridges and bonds have members")
		}
		if !DialsUp(i.Type) && i.Type != api.InterfaceTypeWifi && (Str(i.Username) != "" || Str(i.Password) != "") {
			v.add(p("username"), "Only PPPoE and mobile interfaces have a user name and password, and Wi-Fi a password")
		}
		v.tunnel(i)
		switch i.Type {
		case api.InterfaceTypeEthernet, api.InterfaceTypeGre, api.InterfaceTypeIpip, api.InterfaceTypeSit, api.InterfaceTypeN6rd, api.InterfaceTypeDslite, api.InterfaceTypeMapE, api.InterfaceTypeMapT, api.InterfaceTypeVxlan, api.InterfaceTypeGeneve, api.InterfaceTypeL2tp:
		case api.InterfaceTypeVlan:
			if id := Int(i.VlanId); id < 1 || id > 4094 {
				v.add(p("vlanId"), "The VLAN number must be between 1 and 4094")
			} else {
				k := fmt.Sprintf("%s/%d", Str(i.Parent), id)
				if other, dup := vlans[k]; dup {
					v.add(p("vlanId"), "VLAN %d on %s is already used by %s", id, Str(i.Parent), other)
				}
				vlans[k] = i.Name
			}
		case api.InterfaceTypeBridge, api.InterfaceTypeBond:
			refs(v, ifaces, "interface", List(i.Members), p("members"))
			for _, m := range List(i.Members) {
				if other, dup := bridgeOf[m]; dup && other != i.Name {
					v.add(p("members"), "%s is already a member of %s", m, other)
				}
				bridgeOf[m] = i.Name
				if mi, ok := ifaces[m]; ok {
					if !CarriesEthernet(mi.Type) || mi.Type == api.InterfaceTypeBridge {
						v.add(p("members"), "%s cannot be a member", m)
					} else if i.Type == api.InterfaceTypeBond && mi.Type != api.InterfaceTypeEthernet {
						v.add(p("members"), "%s is not a physical port", m)
					}
					if mi.Mode != api.InterfaceModeNone {
						v.add(p("members"), "Set the mode of %s to none. %s holds the address", m, i.Name)
					} else if !Bare(mi) {
						v.add(p("members"), "Turn IPv6 of %s off. %s holds the address", m, i.Name)
					}
				}
			}
		case api.InterfaceTypeWireguard, api.InterfaceTypeIpsec, api.InterfaceTypeTailscale, api.InterfaceTypeCloudflared, api.InterfaceTypeOpenvpn, api.InterfaceTypeZerotier, api.InterfaceTypePangolin, api.InterfaceTypeNgrok:
			if i.Mode == api.InterfaceModeDhcp {
				v.add(p("mode"), "A VPN tunnel has a fixed address or none")
			}
		case api.InterfaceTypeMobile, api.InterfaceTypeWifi: // see mobile.go and wifi.go
		case api.InterfaceTypePppoe:
			if i.Mode != api.InterfaceModeNone {
				v.add(p("mode"), "Set the mode to none. The provider assigns the address")
			}
			for f, s := range map[string]string{"username": Str(i.Username), "password": Str(i.Password)} {
				if s == "" {
					v.add(p(f), "PPPoE needs a %s", f)
				} else if len(s) > 255 || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
					v.add(p(f), "The %s has characters that cannot be used", f)
				}
			}
			if other, dup := pppoeOn[Str(i.Parent)]; dup {
				v.add(p("parent"), "%s already uses this interface for PPPoE", other)
			}
			pppoeOn[Str(i.Parent)] = i.Name
		default:
			v.add(p("type"), "%q is not an interface type", i.Type)
		}
		for _, a := range List(i.Addresses) {
			pre, err := netip.ParsePrefix(a)
			if err != nil || pre.Addr().Is4In6() || pre.Addr().IsUnspecified() || pre.Addr().IsMulticast() || pre.Addr().IsLoopback() {
				v.add(p("addresses"), "%q is not an address with prefix length, such as 192.168.1.1/24", a)
				continue
			}
			if r := ipset.FromPrefix(pre); pre.Addr().Is4() && pre.Bits() < 31 && (pre.Addr() == r.From || pre.Addr() == r.To) {
				v.add(p("addresses"), "%s is the network or broadcast address of its network", a)
			}
			for _, n := range nets {
				if n.prefix.Overlaps(pre) && n.iface != i.Name && !off && vrfOf[n.iface] == vrfOf[i.Name] {
					v.add(p("addresses"), "%s overlaps with %s on %s", a, n.prefix, n.iface)
				}
			}
			if !off {
				nets = append(nets, network{i.Name, pre})
			}
		}
	}
	// An interface must not end up on top of itself.
	for _, i := range v.c.Interfaces {
		below := func(n string) []string {
			x := ifaces[n]
			out := slices.Clone(List(x.Members))
			if Str(x.Parent) != "" {
				out = append(out, *x.Parent)
			}
			return out
		}
		if reaches(i.Name, i.Name, below, map[string]bool{}) {
			v.add(at("interfaces", i.Name), "%s is built on top of itself", i.Name)
		}
	}
}

// reaches reports whether following next from start leads to target.
func reaches(start, target string, next func(string) []string, seen map[string]bool) bool {
	for _, n := range next(start) {
		if n == target {
			return true
		}
		if !seen[n] {
			seen[n] = true
			if reaches(n, target, next, seen) {
				return true
			}
		}
	}
	return false
}

func (v *checker) zones(ifaces map[string]api.Interface) {
	member := map[string]string{}
	for _, i := range v.c.Interfaces {
		for _, m := range List(i.Members) {
			member[m] = i.Name
		}
	}
	zoneOf := map[string]string{}
	manageable := slices.ContainsFunc(v.c.Policies, func(p api.Policy) bool {
		return p.To == Firewall && p.Action == api.PolicyActionAllow && !Bool(p.Disabled)
	})
	for _, z := range v.c.Zones {
		if z.Name == Firewall {
			v.add(at("zones", z.Name), "This name is reserved for the firewall itself. Choose another")
		}
		refs(v, ifaces, "interface", z.Interfaces, at("zones", z.Name, "interfaces"))
		for _, i := range z.Interfaces {
			if other, dup := zoneOf[i]; dup && other != z.Name {
				v.add(at("zones", z.Name, "interfaces"), "%s is already in zone %s", i, other)
			}
			zoneOf[i] = z.Name
			if b := member[i]; b != "" {
				v.add(at("zones", z.Name, "interfaces"), "%s is a member of %s. Put %s in the zone", i, b, b)
			}
		}
		if z.Access != nil {
			for _, a := range *z.Access {
				switch a {
				case api.ZoneAccessHttps, api.ZoneAccessSsh:
					manageable = manageable || len(z.Interfaces) > 0
				case api.ZoneAccessPing, api.ZoneAccessDns, api.ZoneAccessNtp, api.ZoneAccessCentral, api.ZoneAccessApi:
				default:
					v.add(at("zones", z.Name, "access"), "%q is not a service of the firewall", a)
				}
			}
		}
	}
	if !manageable {
		v.add(at("zones"), "No zone can manage the firewall. Give a zone with an interface access to https or ssh")
	}
}

func (v *checker) addresses(addrs map[string]api.Address, ifaces map[string]api.Interface) {
	for _, a := range v.c.Addresses {
		p := func(f string) []string { return at("addresses", a.Name, f) }
		v.interfaceObject(a, ifaces)
		if len(List(a.Values)) > 0 && a.Type != api.AddressTypeStatic && a.Type != api.AddressTypeDns {
			v.add(p("values"), "A %s object has no values", a.Type)
		}
		if len(List(a.Members)) > 0 && a.Type != api.AddressTypeGroup {
			v.add(p("members"), "Only a group has members")
		}
		if Str(a.Url) != "" && a.Type != api.AddressTypeFeed {
			v.add(p("url"), "Only a feed has a URL")
		}
		if a.Catalog != nil && *a.Catalog != "" && a.Type != api.AddressTypeFeed {
			v.add(p("catalog"), "Only a feed can be a ready-made list")
		}
		if a.Type != api.AddressTypeFeed && (Str(a.Key)+Str(a.Username)+Str(a.KeyHeader) != "" || a.Format != nil && *a.Format != "") {
			v.add(p("key"), "Only a feed has an account, a key or a format")
		}
		if a.RefreshMinutes != nil && (*a.RefreshMinutes < 1 || *a.RefreshMinutes > 10080) {
			v.add(p("refreshMinutes"), "Refresh between every 1 and 10080 minutes")
		}
		if h := Int(a.HitHours); a.HitHours != nil && (h < 1 || h > 720) {
			v.add(p("hitHours"), "Use 1 to 720 hours")
		} else if h > 0 && a.Type != api.AddressTypeHoneypot {
			v.add(p("hitHours"), "Only a honeypot object has hit-hours")
		}
		switch a.Type {
		case api.AddressTypeStatic:
			if len(List(a.Values)) == 0 {
				v.add(p("values"), "Add a host, network or range")
			}
			for _, s := range List(a.Values) {
				if _, err := ipset.Parse(s); err != nil {
					v.add(p("values"), "%v", err)
				}
			}
		case api.AddressTypeDns:
			if len(List(a.Values)) == 0 {
				v.add(p("values"), "Add a host name")
			}
			for _, s := range List(a.Values) {
				if !HostName(s) || net.ParseIP(s) != nil {
					v.add(p("values"), "%q is not a host name", s)
				}
			}
		case api.AddressTypeGroup:
			if len(List(a.Members)) == 0 {
				v.add(p("members"), "Add an address object")
			}
			refs(v, addrs, "address object", List(a.Members), p("members"))
			if reaches(a.Name, a.Name, func(n string) []string { return List(addrs[n].Members) }, map[string]bool{}) {
				v.add(p("members"), "The group contains itself")
			}
		case api.AddressTypeFeed:
			if v.feed(a); a.Catalog != nil && *a.Catalog != "" {
				break
			}
			if u, err := url.Parse(Str(a.Url)); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
				v.add(p("url"), "Enter an http or https address")
			}
		case api.AddressTypeDynamic, api.AddressTypeInterface, api.AddressTypeZone, api.AddressTypeDevice, api.AddressTypeUser, api.AddressTypeTag, api.AddressTypeCountry, api.AddressTypeHoneypot: // see tags.go
		default:
			v.add(p("type"), "%q is not an object type", a.Type)
		}
	}
}

func (v *checker) services(svcs map[string]api.Service) {
	for _, s := range v.c.Services {
		p := func(f string) []string { return at("services", s.Name, f) }
		if len(List(s.Members)) > 0 && s.Protocol != api.ServiceProtocolGroup {
			v.add(p("members"), "Only a group has members")
		}
		switch s.Protocol {
		case api.ServiceProtocolTcp, api.ServiceProtocolUdp:
			for _, r := range List(s.Ports) {
				if _, _, err := PortRange(r); err != nil {
					v.add(p("ports"), "%v", err)
				}
			}
		case api.ServiceProtocolIcmp, api.ServiceProtocolEsp, api.ServiceProtocolAh, api.ServiceProtocolGre, api.ServiceProtocolGroup:
			if len(List(s.Ports)) > 0 {
				v.add(p("ports"), "Only tcp and udp services have ports")
			}
			if s.Protocol != api.ServiceProtocolGroup {
				break
			}
			if len(List(s.Members)) == 0 {
				v.add(p("members"), "Add a service")
			}
			refs(v, svcs, "service", List(s.Members), p("members"))
			if reaches(s.Name, s.Name, func(n string) []string { return List(svcs[n].Members) }, map[string]bool{}) {
				v.add(p("members"), "The group contains itself")
			}
		default:
			v.add(p("protocol"), "%q is not a protocol", s.Protocol)
		}
	}
}

func (v *checker) policies(zones map[string]api.Zone, addrs map[string]api.Address, svcs map[string]api.Service) {
	for _, r := range v.c.Policies {
		p := func(f string) []string { return at("policies", r.Name, f) }
		goesOn := r.Action == api.PolicyActionContinue
		if !goesOn || r.From != "" {
			ref(v, zones, "zone", r.From, p("from"))
		}
		if r.To != Firewall && (!goesOn || r.To != "") {
			ref(v, zones, "zone", r.To, p("to"))
		}
		if name := Str(r.AddSourceTo); name != "" {
			ref(v, addrs, "address object", name, p("addSourceTo"))
			if a, ok := addrs[name]; ok && a.Type != api.AddressTypeDynamic {
				v.add(p("addSourceTo"), "%s is a %s object. Choose a dynamic one", name, a.Type)
			}
		}
		if r.AddSourceMinutes != nil && (*r.AddSourceMinutes < 1 || *r.AddSourceMinutes > 525600) {
			v.add(p("addSourceMinutes"), "Remember for 1 to 525600 minutes")
		}
		refs(v, addrs, "address object", List(r.Sources), p("sources"))
		refs(v, addrs, "address object", List(r.Destinations), p("destinations"))
		refs(v, svcs, "service", List(r.Services), p("services"))
		if !slices.Contains([]api.PolicyAction{api.PolicyActionAllow, api.PolicyActionDeny, api.PolicyActionReject, api.PolicyActionContinue}, r.Action) {
			v.add(p("action"), "%q is not an action", r.Action)
		}
	}
}

func v4(s string) bool {
	a, ok := oneAddress(s)
	return ok && a.Is4()
}

// oneAddress reads the address of one machine.
func oneAddress(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	return a, err == nil && !a.Is4In6() && a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast()
}

func (v *checker) nat(zones map[string]api.Zone, addrs map[string]api.Address, svcs map[string]api.Service) {
	for _, r := range v.c.SourceNat {
		p := func(f string) []string { return at("sourceNat", r.Name, f) }
		if Str(r.From) != "" {
			ref(v, zones, "zone", *r.From, p("from"))
		}
		ref(v, zones, "zone", r.To, p("to"))
		refs(v, addrs, "address object", List(r.Sources), p("sources"))
		refs(v, addrs, "address object", List(r.Destinations), p("destinations"))
		refs(v, svcs, "service", List(r.Services), p("services"))
		if _, _, prefix := PrefixNat(r); prefix && len(List(r.Destinations))+len(List(r.Services)) > 0 {
			v.add(p("insidePrefix"), "Translating whole networks one to one works in both directions, so it cannot depend on the destination or the service")
		}
		if Bool(r.Keep) && (Str(r.Address) != "" || Str(r.InsidePrefix) != "" || Bool(r.Ipv6)) {
			v.add(p("keep"), "Leave the sender as it is, or give it another address, not both")
		}
		if a := Str(r.Address); a != "" {
			if _, ok := oneAddress(a); !ok {
				v.add(p("address"), "%q is not an IP address", a)
			} else if Bool(r.Ipv6) {
				v.add(p("ipv6"), "Give an address or turn on ipv6, not both")
			}
		}
		v.prefixNat(r, p)
	}
	for _, r := range v.c.DestinationNat {
		p := func(f string) []string { return at("destinationNat", r.Name, f) }
		ref(v, zones, "zone", r.From, p("from"))
		refs(v, addrs, "address object", List(r.Sources), p("sources"))
		target, ok := oneAddress(r.Target)
		if !ok {
			v.add(p("target"), "%q is not an IP address", r.Target)
		}
		if s := Str(r.Address); s != "" {
			if a, good := oneAddress(s); !good {
				v.add(p("address"), "%q is not an IP address", s)
			} else if ok && a.Is4() != target.Is4() {
				v.add(p("address"), "The address and the target must both be IPv4 or both IPv6")
			}
		}
		if r.Protocol != api.DestinationNatProtocolTcp && r.Protocol != api.DestinationNatProtocolUdp {
			v.add(p("protocol"), "Choose tcp or udp")
		}
		ports, err := ForwardPorts(v.c, r)
		if err != nil {
			v.add(p("port"), "%v", err)
		}
		if t := Str(r.TargetPort); t != "" {
			tf, tt, err := PortRange(t)
			if err != nil {
				v.add(p("targetPort"), "%v", err)
			} else if tf != tt || len(ports) != 1 || strings.Contains(ports[0], "-") {
				v.add(p("targetPort"), "Only a single port can be changed. Leave this empty for a range or several ports")
			}
		}
	}
}

// staticRoutes checks the routes of one VRF, or of the main table.
func (v *checker) staticRoutes(vrf string, routes []api.Route, addrs map[string]api.Address, path []string) {
	ifaces, _ := named(v)
	vrfOf := VrfOf(v.c)
	for _, r := range routes {
		p := func(f ...string) []string { return slices.Concat(path, at(r.Destination), f) }
		gw, err := netip.ParseAddr(r.Gateway)
		if out := Str(r.Interface); out != "" {
			ref(v, ifaces, "interface", out, p("interface"))
			if i, ok := ifaces[out]; ok && !Tunnel(i.Type) && i.Type != api.InterfaceTypeGre && i.Type != api.InterfaceTypeIpip && i.Type != api.InterfaceTypeSit {
				v.add(p("interface"), "Only a VPN, gre, ipip or sit tunnel can be used without a gateway")
			} else if ok && vrfOf[out] != vrf {
				v.add(p("interface"), "%s uses another routing table", out)
			} else if ok && i.Type == api.InterfaceTypeTailscale {
				v.add(p("interface"), "Tailscale makes its own routes. Turn on accept-routes on %s instead", out)
			} else if ok && i.Type == api.InterfaceTypeZerotier {
				v.add(p("interface"), "ZeroTier makes its own routes. Add a managed route on the controller and accept it on %s instead", out)
			}
			if r.Gateway != "" {
				v.add(p("gateway"), "Give a gateway or an interface, not both")
			}
		} else if err != nil || gw.Zone() != "" || gw.Is4In6() {
			v.add(p("gateway"), "%q is not an IP address", r.Gateway)
		} else if GatewayInterfaceIn(v.c, vrf, gw) == "" {
			v.add(p("gateway"), "%s is not in the network of an interface with a static address", gw)
		}
		if _, isObject := addrs[r.Destination]; !isObject {
			dst, err := netip.ParsePrefix(r.Destination)
			if err != nil || dst.Addr().Is4In6() {
				v.add(p(), "%q is neither a network nor an address object", r.Destination)
			} else if dst != dst.Masked() {
				v.add(p(), "Did you mean %s?", dst.Masked())
			} else if gw.IsValid() && dst.Addr().Is4() != gw.Is4() {
				v.add(p("gateway"), "The network and the gateway must both be IPv4 or both IPv6")
			}
		}
		if r.Metric != nil && (*r.Metric < 0 || *r.Metric > 65535) {
			v.add(p("metric"), "The metric must be between 0 and 65535")
		}
	}
}

// DHCPNetwork finds the IPv4 network of i that contains a.
func DHCPNetwork(i api.Interface, a netip.Addr) (netip.Prefix, bool) {
	for _, s := range List(i.Addresses) {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p.Contains(a) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

func (v *checker) dhcp(ifaces map[string]api.Interface) {
	for _, d := range v.c.Dhcp {
		p := func(f ...string) []string { return append(at("dhcp", d.Interface), f...) }
		ref(v, ifaces, "interface", d.Interface, p())
		i := ifaces[d.Interface]
		start, err1 := netip.ParseAddr(d.Start)
		end, err2 := netip.ParseAddr(d.End)
		net1, ok1 := DHCPNetwork(i, start)
		net2, ok2 := DHCPNetwork(i, end)
		without := d.Start == "" && d.End == "" && !FirstIPv4(i).IsValid() && HasIPv6Network(i)
		v.dhcpv6(d, i)
		switch {
		case without: // only IPv6
		case err1 != nil || !ok1:
			v.add(p("start"), "The first address must be in the network of %s", d.Interface)
		case err2 != nil || !ok2 || net1 != net2:
			v.add(p("end"), "The last address must be in the same network as the first")
		case end.Less(start):
			v.add(p("end"), "The last address is lower than the first")
		}
		if d.LeaseMinutes != nil && (*d.LeaseMinutes < 2 || *d.LeaseMinutes > 525600) {
			v.add(p("leaseMinutes"), "The lease must be between 2 minutes and a year")
		}
		for _, s := range List(d.DnsServers) {
			if _, ok := oneAddress(s); !ok && s != ThisFirewall {
				v.add(p("dnsServers"), "%q is not an IP address", s)
			}
		}
		if d.Reservations == nil {
			continue
		}
		seen := map[string]string{}
		for _, r := range *d.Reservations {
			rp := func(f string) []string { return p("reservations", r.Name, f) }
			if !labelRE.MatchString(r.Name) {
				v.add(rp("name"), "%q is not a host name", r.Name)
			}
			mac, err := net.ParseMAC(r.Mac)
			if err != nil || len(mac) != 6 {
				v.add(rp("mac"), "%q is not a hardware address, such as 00:11:22:33:44:55", r.Mac)
			}
			a, err := netip.ParseAddr(r.Address)
			if only6 := r.Address == "" && Str(r.HostPart) != ""; only6 {
				// Only IPv6 is fixed.
			} else if _, ok := DHCPNetwork(i, a); err != nil || !ok {
				v.add(rp("address"), "The address must be in the network of %s", d.Interface)
			}
			for _, k := range []string{"n" + r.Name, "m" + mac.String(), "a" + r.Address} {
				if k == "a" {
					continue
				}
				if other, dup := seen[k]; dup {
					v.add(rp("address"), "The name, hardware address or address is already used by %s", other)
					break
				}
				seen[k] = r.Name
			}
		}
	}
}

func (v *checker) dnsAndNtp() {
	d := v.c.Dns
	for _, f := range d.Forwarders {
		if a, err := netip.ParseAddr(f); err != nil || a.Zone() != "" || a.IsUnspecified() {
			v.add(at("dns", "forwarders"), "%q is not an IP address", f)
		}
	}
	if s := Str(d.Domain); s != "" && !HostName(s) {
		v.add(at("dns", "domain"), "%q is not a domain name", s)
	}
	if d.Hosts != nil {
		keys(v, "dns", *d.Hosts, func(h api.DnsHost) string { return h.Name }, nil, "")
		for _, h := range *d.Hosts {
			if !HostName(strings.TrimPrefix(h.Name, "*.")) {
				v.add(at("dns", "hosts", h.Name), "%q is not a host name", h.Name)
			}
			a, err := netip.ParseAddr(h.Address)
			if err != nil || a.Zone() != "" {
				v.add(at("dns", "hosts", h.Name, "address"), "%q is not an IP address", h.Address)
			}
			if s := Str(h.Ipv6); s != "" {
				if b, err := netip.ParseAddr(s); err != nil || !b.Is6() || b.Is4In6() || b.Zone() != "" {
					v.add(at("dns", "hosts", h.Name, "ipv6"), "%q is not an IPv6 address", s)
				} else if a.IsValid() && !a.Is4() {
					v.add(at("dns", "hosts", h.Name, "ipv6"), "The other address is IPv6 already. Put an IPv4 address there")
				}
			}
		}
	}
	for _, s := range List(v.c.System.DnsServers) {
		if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" || a.IsUnspecified() {
			v.add(at("system", "dnsServers"), "%q is not an IP address", s)
		} else if a.Unmap().IsLoopback() {
			v.add(at("system", "dnsServers"), "%s is the firewall itself. Leave this empty to use the same servers as the network", s)
		}
	}
	for _, s := range v.c.Ntp.Servers {
		if _, err := netip.ParseAddr(s); err != nil && !HostName(s) {
			v.add(at("ntp", "servers"), "%q is not a host name or IP address", s)
		}
	}
}
