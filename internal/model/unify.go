package model

import (
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// A policy can say more than allow or deny: where to send the traffic, which
// way out it takes, which sender the other side sees. The kernel decides these
// at different moments, before and after routing. withPolicies takes the
// policies apart into one list for each of those moments, such that the first
// policy that matches decides everywhere.
//
// What it makes has a name with a slash, which nobody can enter:
//
//	std/NAME   from a standard
//	net/NAME   from a network translation
//	NAME/2     more parts of the policy NAME
//	NAME/x     objects that the policy NAME needs
//	NAME.RULE  a policy of the rule set that NAME applies
const (
	standardPrefix    = "std/"
	translationPrefix = "net/"
)

// Made reports whether an entry of the effective configuration has no
// counterpart with the same name in the one that people edit.
func Made(name string) bool { return strings.ContainsAny(name, "/.") }

// HasParts reports whether p does more than to decide.
func HasParts(p api.Policy) bool {
	return p.SendTo != nil || p.Sender != nil || p.WayOut != nil || p.WebFirewall != nil || p.SignIn != nil || p.Guard != nil || Str(p.Bandwidth) != "" || p.Action == api.PolicyActionContinue
}

func unified(c Config) bool {
	return len(List(c.NetworkTranslations)) > 0 || len(steering(c)) > 0 ||
		slices.ContainsFunc(List(c.Standards), func(s api.Standard) bool {
			return s.Sender != nil || s.WayOut != nil || s.Ips != nil || s.Bandwidth != nil
		}) ||
		slices.ContainsFunc(c.Policies, func(p api.Policy) bool {
			return p.SendTo != nil || p.Sender != nil || p.WayOut != nil || p.WebFirewall != nil || p.SignIn != nil || p.Ips != nil && *p.Ips == api.IpsModeOff || p.Action == api.PolicyActionContinue && !onList(p)
		})
}

// withPolicies fills the lists for source NAT, port forwards, policy routes and
// published services from the policies and standards of c. It wants the objects
// in c resolved. Its result has none of the parts left, so doing it again
// changes nothing.
func withPolicies(c Config) Config {
	if !unified(c) {
		return c
	}
	l := lowering{
		c:        c,
		objects:  objectsOf(c),
		senders:  slices.Clone(c.SourceNat),
		forwards: slices.Clone(c.DestinationNat),
		routes:   slices.Clone(List(c.PolicyRoutes)),
		offers:   slices.Clone(List(c.PublishedServices)),
		steering: steering(c),
	}
	for _, t := range List(c.NetworkTranslations) {
		l.senders = append(l.senders, api.SourceNat{Name: translationPrefix + t.Name, Disabled: t.Disabled, From: t.From, To: t.To, InsidePrefix: &t.Inside, OutsidePrefix: &t.Outside})
	}
	for i, p := range c.Policies {
		l.policy(i, p)
	}
	for _, s := range List(c.Standards) {
		if s.Sender != nil {
			l.senders = append(l.senders, sourceNat(api.SourceNat{Name: standardPrefix + s.Name, Disabled: s.Disabled, From: s.From, To: s.To}, *s.Sender))
		}
		if s.WayOut != nil {
			l.routes = append(l.routes, policyRoute(api.PolicyRoute{Name: standardPrefix + s.Name, Disabled: s.Disabled, From: Str(s.From)}, *s.WayOut))
		}
	}
	l.byTag()
	c.Policies = l.policies
	c.SourceNat, c.DestinationNat = l.senders, l.forwards
	if len(l.routes) > 0 {
		c.PolicyRoutes = &l.routes
	}
	if len(l.offers) > 0 {
		c.PublishedServices = &l.offers
	}
	c.Addresses = slices.Concat(c.Addresses, l.addresses)
	c.Services = slices.Concat(c.Services, l.services)
	var rest []api.Standard
	for _, s := range List(c.Standards) {
		if s.Sender, s.WayOut, s.Ips, s.Bandwidth = nil, nil, nil, nil; s.Quiet != nil || s.LogKeyword != nil {
			rest = append(rest, s)
		}
	}
	if c.Standards, c.NetworkTranslations = nil, nil; len(rest) > 0 {
		c.Standards = &rest
	}
	return c
}

type lowering struct {
	c         Config
	objects   map[string]api.Address
	policies  []api.Policy
	senders   []api.SourceNat
	forwards  []api.DestinationNat
	routes    []api.PolicyRoute
	offers    []api.PublishedService
	addresses []api.Address
	services  []api.Service
	steering  []api.SdwanSteering
}

func (l *lowering) policy(i int, p api.Policy) {
	plain := p
	plain.SendTo, plain.Sender, plain.WayOut, plain.WebFirewall, plain.SignIn = nil, nil, nil, nil, nil
	std := l.standardIps(p)
	if p.Ips != nil && *p.Ips == api.IpsModeOff {
		plain.Ips = nil
	} else if p.Ips == nil && std != nil && p.Action == api.PolicyActionAllow && p.To != Firewall {
		plain.Ips = std
	}
	plain.Bandwidth = l.bandwidth(p)
	switch s := p.SendTo; {
	case s != nil && Str(s.Pool) != "":
		l.publish(i, p)
		return
	case s != nil:
		ok := l.forward(p, &plain)
		if !ok {
			// Without a server there is nothing to allow.
			return
		}
	}
	later := active(l.c.Policies[i+1:])
	wayOut := standardFor(l.c, p, func(s api.Standard) bool { return s.WayOut != nil })
	// What the policy says itself comes before what the zones say.
	rule, steered := l.steeredBy(p)
	steered = steered && (wayOut == nil || Str(p.Bandwidth) != "")
	if p.WayOut != nil {
		l.routes = append(l.routes, policyRoute(routeFor(plain, ""), *p.WayOut))
	} else if steered {
		l.routes = append(l.routes, steeringRoute(routeFor(plain, p.To), p.Name+"/", rule))
	} else if p.Action != api.PolicyActionContinue && p.SendTo == nil && p.To != Firewall && len(List(p.Apps)) == 0 &&
		slices.ContainsFunc(later, func(o api.Policy) bool {
			_, steered := l.steeredBy(o)
			return (o.WayOut != nil || steered) && meets(p.From, o.From)
		}) {
		// The policies below are not for this traffic.
		if wayOut != nil {
			l.routes = append(l.routes, policyRoute(routeFor(plain, ""), *wayOut.WayOut))
		} else {
			l.routes = append(l.routes, policyRoute(routeFor(plain, p.To), api.PolicyWayOut{Normal: ptr(true)}))
		}
	}
	if p.Sender != nil {
		l.senders = append(l.senders, sourceNat(senderFor(plain), *p.Sender))
	} else if p.Action == api.PolicyActionAllow && p.To != Firewall && len(List(p.Apps)) == 0 &&
		slices.ContainsFunc(later, func(o api.Policy) bool { return o.Sender != nil && meets(p.From, o.From) && meets(plain.To, o.To) }) {
		sender := api.PolicySender{Use: ptr(api.PolicySenderUseKeep)}
		if s := standardFor(l.c, plain, func(s api.Standard) bool { return s.Sender != nil }); s != nil {
			sender = *s.Sender
		}
		l.senders = append(l.senders, sourceNat(senderFor(plain), sender))
	}
	if p.Action != api.PolicyActionContinue || onList(p) {
		l.policies = append(l.policies, plain)
	}
}

// onList reports whether a policy that goes on stays in the list, because it
// writes to the log, limits senders or sets the bandwidth.
func onList(p api.Policy) bool { return Bool(p.Log) || p.Guard != nil || Str(p.Bandwidth) != "" }

// active leaves out the policies that are off.
func active(ps []api.Policy) []api.Policy {
	var out []api.Policy
	for _, p := range ps {
		if !Bool(p.Disabled) {
			out = append(out, p)
		}
	}
	return out
}

// meets reports whether two zones can be the same. Empty means any.
func meets(a, b string) bool { return a == "" || b == "" || a == b }

// standardFor finds the first standard for the zones of p that has says yes to.
func standardFor(c Config, p api.Policy, has func(api.Standard) bool) *api.Standard {
	for _, s := range List(c.Standards) {
		if !Bool(s.Disabled) && has(s) && (Str(s.From) == "" || Str(s.From) == p.From) && s.To == p.To {
			return &s
		}
	}
	return nil
}

func (l *lowering) standardIps(p api.Policy) *api.IpsMode {
	if l.c.Ips == nil || !Bool(l.c.Ips.Enabled) {
		return nil
	}
	p.To = ServersZone(l.c, p)
	if s := standardFor(l.c, p, func(s api.Standard) bool { return s.Ips != nil }); s != nil && *s.Ips != api.IpsModeOff {
		return s.Ips
	}
	return nil
}

func routeFor(p api.Policy, to string) api.PolicyRoute {
	r := api.PolicyRoute{Name: p.Name, Description: p.Description, Disabled: p.Disabled, From: p.From, Sources: p.Sources, Destinations: p.Destinations, Services: p.Services, Tags: p.Tags, Dscp: p.Dscp, Users: p.Users, During: p.During}
	if to != "" {
		r.To = &to
	}
	return r
}

func senderFor(p api.Policy) api.SourceNat {
	s := api.SourceNat{Name: p.Name, Description: p.Description, Disabled: p.Disabled, To: p.To, Sources: p.Sources, Destinations: p.Destinations, Services: p.Services, Tags: p.Tags, Dscp: p.Dscp, Users: p.Users, During: p.During}
	if p.From != "" {
		s.From = &p.From
	}
	return s
}

func policyRoute(r api.PolicyRoute, w api.PolicyWayOut) api.PolicyRoute {
	r.Gateway, r.Interface, r.Lines, r.Site = w.Gateway, w.Interface, w.Lines, w.Site
	r.Quality, r.Normal, r.Strict = w.Quality, w.Normal, w.Strict
	if w.Prefer != nil {
		r.Prefer = ptr(api.PolicyRoutePrefer(*w.Prefer))
	}
	return r
}

func sourceNat(r api.SourceNat, s api.PolicySender) api.SourceNat {
	if s.Use == nil {
		return r
	}
	switch *s.Use {
	case api.PolicySenderUseKeep:
		r.Keep = ptr(true)
	case api.PolicySenderUseAddress:
		r.Address = s.Address
	default:
		r.Ipv6 = s.Ipv6
	}
	return r
}

// firewallAddresses lists the addresses that the destinations of p stand for.
// ok is false when they are not single addresses.
func firewallAddresses(objects map[string]api.Address, p api.Policy) (out []string, ok bool) {
	node := &schema.Node{Kind: schema.List, Object: "address"}
	for _, d := range List(p.Destinations) {
		as, err := stands(objects, node, d)
		if err != nil {
			return nil, false
		}
		out = append(out, as...)
	}
	return out, true
}

// portsOf lists the ports of a protocol that the services of p have.
func portsOf(c Config, services []string, protocol string) []string {
	var out []string
	seen := map[string]bool{}
	var add func(string)
	add = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		for _, s := range c.Services {
			if s.Name != name {
				continue
			}
			for _, m := range List(s.Members) {
				add(m)
			}
			if string(s.Protocol) == protocol {
				out = append(out, List(s.Ports)...)
			}
		}
	}
	for _, s := range services {
		add(s)
	}
	return out
}

// forward makes the port forwards of p, and turns plain into the policy that
// the forwarded traffic meets.
func (l *lowering) forward(p api.Policy, plain *api.Policy) bool {
	target, valid := oneAddress(Str(p.SendTo.Address))
	if !valid {
		return false
	}
	addrs, ok := firewallAddresses(l.objects, p)
	addrs = slices.DeleteFunc(addrs, func(s string) bool { a, _ := oneAddress(s); return a.Is4() != target.Is4() })
	if !ok || len(List(p.Destinations)) > 0 && len(addrs) == 0 {
		return false
	}
	if len(addrs) == 0 {
		addrs = []string{""}
	}
	var inside []string
	n := 0
	for _, proto := range []string{"tcp", "udp"} {
		ports := portsOf(l.c, List(p.Services), proto)
		if len(ports) == 0 {
			continue
		}
		port := ports[0]
		if len(ports) > 1 {
			port = p.Name + "/from-" + proto
			l.services = append(l.services, api.Service{Name: port, Protocol: api.ServiceProtocol(proto), Ports: &ports})
		}
		name := p.Name + "/to-" + proto
		to := ports
		if t := Str(p.SendTo.Port); t != "" {
			to = []string{t}
		}
		l.services = append(l.services, api.Service{Name: name, Protocol: api.ServiceProtocol(proto), Ports: &to})
		inside = append(inside, name)
		for _, a := range addrs {
			d := api.DestinationNat{Name: p.Name, Description: p.Description, Disabled: p.Disabled, From: p.From, Sources: p.Sources, Tags: p.Tags, Dscp: p.Dscp, Users: p.Users, During: p.During,
				Protocol: api.DestinationNatProtocol(proto), Port: port, Target: target.String(), TargetPort: p.SendTo.Port}
			if n++; n > 1 {
				d.Name = p.Name + "/" + strconv.Itoa(n)
			}
			if a != "" {
				d.Address = &a
			}
			l.forwards = append(l.forwards, d)
		}
	}
	if len(inside) == 0 {
		return false
	}
	object := p.Name + "/server"
	l.addresses = append(l.addresses, api.Address{Name: object, Type: api.AddressTypeStatic, Values: &[]string{target.String()}})
	plain.To = ServersZone(l.c, p)
	plain.Destinations, plain.Services = &[]string{object}, &inside
	return true
}

// ServersZone is the zone where the traffic of p goes: the one it names, or
// that of the servers it is sent to. It is empty when nothing tells.
func ServersZone(c Config, p api.Policy) string {
	if p.To != "" || p.SendTo == nil {
		return p.To
	}
	c = withClusterProxies(c)
	p.SendTo = SentTo(c, p)
	if a, ok := oneAddress(Str(p.SendTo.Address)); ok {
		return ZoneOf(c, a)
	}
	zone := ""
	for _, pool := range List(c.ServerPools) {
		if pool.Name != Str(p.SendTo.Pool) {
			continue
		}
		if k := pool.Kubernetes; k != nil {
			if Str(k.Container) == "" {
				// Not from the servers, which come and go without a commit.
				for _, x := range List(c.KubernetesClusters) {
					if x.Name == Str(k.Cluster) {
						return x.Zone
					}
				}
				return ""
			}
			pool.Servers = followsOwn(c, *k)
		}
		for _, s := range pool.Servers {
			a, ok := oneAddress(s.Address)
			if !ok {
				if as, err := stands(objectsOf(c), &schema.Node{Kind: schema.List, Object: "address"}, s.Address); err == nil {
					a, ok = oneAddress(as[0])
				}
			}
			if !ok {
				return ""
			}
			if z := ZoneOf(c, a); z == "" || zone != "" && z != zone {
				return ""
			} else {
				zone = z
			}
		}
	}
	return zone
}

// ServerZones tells the zone of the servers for policies that leave it out.
func ServerZones(c Config) *map[string]string {
	c = withServices(withAddresses(c))
	out := map[string]string{}
	for _, p := range c.Policies {
		if p.To == "" && p.SendTo != nil {
			if z := ServersZone(c, p); z != "" {
				out[p.Name] = z
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return &out
}

// ZoneOf finds the zone that an inside address is in, from the networks of the
// interfaces and the static routes.
func ZoneOf(c Config, a netip.Addr) string {
	i := GatewayInterface(c, a)
	if i == "" {
		best := -1
		for _, r := range c.Routes {
			p, err := netip.ParsePrefix(r.Destination)
			if err != nil || !p.Contains(a) || p.Bits() <= best || p.Bits() == 0 {
				continue
			}
			best, i = p.Bits(), Str(r.Interface)
			if gw, err := netip.ParseAddr(r.Gateway); err == nil {
				i = GatewayInterface(c, gw)
			}
		}
	}
	for _, z := range c.Zones {
		if i != "" && slices.Contains(z.Interfaces, i) {
			return z.Name
		}
	}
	return ""
}

// PublishMode is how the proxy treats the traffic of a policy.
func PublishMode(s api.SendTo) api.PublishedServiceMode {
	if s.Mode != nil && *s.Mode != "" {
		return api.PublishedServiceMode(*s.Mode)
	}
	if Str(s.Certificate) != "" {
		return api.PublishedServiceModeHttps
	}
	return api.PublishedServiceModeTcp
}

// publish offers a pool of servers through the proxy. Policies that differ only
// in the zone where the traffic comes in share one entry.
func (l *lowering) publish(i int, p api.Policy) {
	s := p.SendTo
	followed := false
	x := api.PublishedService{Name: p.Name, Description: p.Description, Disabled: p.Disabled, Log: p.Log, LogKeyword: p.LogKeyword, Sources: p.Sources, Guard: p.Guard,
		Mode: PublishMode(*s), Certificate: s.Certificate, HostNames: s.HostNames, Path: s.Path, RedirectHttp: s.RedirectHttp, Servers: []api.PublishedServer{}}
	if n := Str(s.ReverseProxy); n != "" {
		x.ReverseProxy, x.Certificates = s.ReverseProxy, WebsiteOf(l.c, api.PublishedService{ReverseProxy: s.ReverseProxy}).Certificates
	}
	if p.From != "" {
		x.From = []string{p.From}
	}
	for _, pool := range List(l.c.ServerPools) {
		if pool.Name != Str(s.Pool) {
			continue
		}
		followed = pool.Kubernetes != nil
		x = WithPool(x, pool)
	}
	x = withCertificates(l.c, x)
	if i := p.SignIn; i != nil && Bool(i.Enabled) {
		x.SignIn, x.Users = i, p.Users
	}
	if w := p.WebFirewall; w != nil {
		x.Protection = &api.WebFirewallProtection{Mode: w.Mode}
		if l.c.WebFirewall != nil {
			for _, f := range List(l.c.WebFirewall.Profiles) {
				if f.Name == Str(w.Profile) {
					x.Protection.Level, x.Protection.Apps, x.Protection.Exceptions = f.Level, f.Apps, f.Exceptions
				}
			}
		}
	}
	addrs, ok := firewallAddresses(l.objects, p)
	ports := portsOf(l.c, List(p.Services), "tcp")
	if !ok || len(ports) != 1 || len(x.Servers) == 0 && !followed {
		return
	}
	from, to, err := PortRange(ports[0])
	if err != nil || from != to {
		return
	}
	x.Port = from
	if zone := ServersZone(l.c, p); zone != "" {
		var after []string
		for _, b := range active(l.c.Policies[:i]) {
			if b.From == p.From && b.To == zone && b.SendTo == nil && len(List(b.Apps)) == 0 && (b.Action == api.PolicyActionDeny || b.Action == api.PolicyActionReject) {
				after = append(after, b.Name)
			}
		}
		if len(after) > 0 {
			x.After = &after
		}
	}
	if len(addrs) == 0 {
		addrs = []string{""}
	}
	for n, a := range addrs {
		y := x
		if a != "" {
			y.Address = &a
		}
		if n > 0 {
			y.Name = p.Name + "/" + strconv.Itoa(n+1)
		}
		if k := slices.IndexFunc(l.offers, func(o api.PublishedService) bool { return sameOffer(o, y) }); k >= 0 {
			o := &l.offers[k]
			o.From = slices.Concat(o.From, y.From)
			if all := slices.Concat(List(o.After), List(y.After)); len(all) > 0 {
				o.After = &all
			}
			continue
		}
		l.offers = append(l.offers, y)
	}
}

// sameOffer reports whether two services differ only in their zones and name.
func sameOffer(a, b api.PublishedService) bool {
	if len(b.From) == 0 || slices.Contains(a.From, b.From[0]) {
		return false
	}
	a.Name, a.From, a.After, a.Description = "", nil, nil, nil
	b.Name, b.From, b.After, b.Description = "", nil, nil, nil
	return reflect.DeepEqual(a, b)
}

// refusers lists the policies from zone that refuse traffic before s.
func refusers(c Config, zone string, s api.PublishedService) []string {
	var out []string
	for _, p := range c.Policies {
		if p.From == zone && slices.Contains(List(s.After), p.Name) {
			out = append(out, p.Name)
		}
	}
	return out
}

// Before lists the policies that refuse traffic to all services of l before
// those are reached.
func Before(c Config, l Listener) []api.Policy {
	var out []api.Policy
	for _, p := range c.Policies {
		if p.From == l.Zone && !slices.ContainsFunc(l.All(), func(s api.PublishedService) bool { return !slices.Contains(List(s.After), p.Name) }) {
			out = append(out, p)
		}
	}
	return out
}

// withSets puts the policies of rule sets where they are applied. They get the
// name of the place and their own, with a dot, which nobody can enter.
func withSets(c Config) Config {
	if !slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return p.Action == api.PolicyActionApply }) {
		return c
	}
	var out []api.Policy
	for _, a := range c.Policies {
		if a.Action != api.PolicyActionApply {
			out = append(out, a)
			continue
		}
		for _, s := range List(c.RuleSets) {
			if s.Name != Str(a.RuleSet) {
				continue
			}
			for _, p := range s.Policies {
				if p.Action == api.PolicyActionApply || !meets(p.From, a.From) || !meets(p.To, a.To) {
					continue
				}
				p.Name, p.From, p.To = a.Name+"."+p.Name, a.From, a.To
				if Bool(a.Disabled) {
					p.Disabled = a.Disabled
				}
				out = append(out, p)
			}
		}
	}
	c.Policies = out
	return c
}

// PolicyOf finds the policy that an entry of the effective configuration comes
// from. It is the name itself for most.
func PolicyOf(name string) string {
	policy, _, _ := strings.Cut(name, "/")
	return policy
}

func ptr[T any](v T) *T { return &v }
