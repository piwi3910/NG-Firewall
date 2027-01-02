package model

import (
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Modernize fills in what may be missing in c and turns the parts that earlier
// versions had into what replaced them. Everything that reads a configuration
// from outside goes through it.
//
// Source NAT, port forwards, policy routes and published services had lists of
// their own. They become policies, standards, pools of servers, profiles of the
// web firewall and network translations. What the firewall does stays the same:
// entries that leave the decision to others get the action continue, in front of
// the policies there were, in the order they had.
func Modernize(c *Config) {
	Normalize(c)
	convertAssistant(c)
	convertEarlyDrop(c)
	convertTenants(c)
	convert(c)
	convertQuarantine(c)
	for _, s := range SharedConfigs(*c) {
		if s.Config != nil {
			Modernize(s.Config)
		}
	}
}

// convertEarlyDrop moves the switch for XDP from threat blocking to the physical ports.
func convertEarlyDrop(c *Config) {
	if c.ThreatBlocking == nil || c.ThreatBlocking.EarlyDrop == nil {
		return
	}
	off := *c.ThreatBlocking.EarlyDrop == api.ThreatBlockingEarlyDropOff
	port := func(i api.Interface) bool { return i.Type == api.InterfaceTypeEthernet }
	if off && !slices.ContainsFunc(c.Interfaces, port) {
		return // such as a shared configuration, which still turns it off everywhere
	}
	if off {
		c.Interfaces = slices.Clone(c.Interfaces)
		for n, i := range c.Interfaces {
			if port(i) && i.Xdp == nil {
				c.Interfaces[n].Xdp = Ptr(api.InterfaceXdpOff)
			}
		}
	}
	t := *c.ThreatBlocking
	t.EarlyDrop = nil
	c.ThreatBlocking = &t
}

// Legacy reports whether c has parts that Modernize replaces.
func Legacy(c Config) bool {
	return len(c.SourceNat)+len(c.DestinationNat)+len(List(c.PolicyRoutes))+len(List(c.PublishedServices))+len(List(c.DeviceLimits)) > 0
}

type converter struct {
	c        *Config
	policies map[string]bool
	front    []api.Policy
}

func convert(c *Config) {
	if !Legacy(*c) {
		c.PolicyRoutes, c.PublishedServices, c.DeviceLimits = nil, nil, nil
		return
	}
	v := &converter{c: c, policies: map[string]bool{}}
	// The slices can belong to others.
	c.Policies, c.Addresses, c.Services = slices.Clone(c.Policies), slices.Clone(c.Addresses), slices.Clone(c.Services)
	for _, p := range c.Policies {
		v.policies[p.Name] = true
	}
	v.limits()
	for _, r := range List(c.PolicyRoutes) {
		v.route(r)
	}
	v.senders()
	for i, d := range c.DestinationNat {
		v.forward(i, d)
	}
	for _, s := range List(c.PublishedServices) {
		v.publish(s)
	}
	c.Policies = slices.Concat(v.front, c.Policies)
	c.SourceNat, c.DestinationNat, c.PolicyRoutes, c.PublishedServices, c.DeviceLimits = []api.SourceNat{}, []api.DestinationNat{}, nil, nil, nil
}

// free makes a name that taken does not have, from name and a word that says
// what it is for.
func freeName(name, word string, taken func(string) bool) string {
	if !taken(name) {
		return name
	}
	for n := 1; ; n++ {
		end := "-" + word
		if n > 1 {
			end += "-" + strconv.Itoa(n)
		}
		if s := name[:min(len(name), 31-len(end))] + end; !taken(s) {
			return s
		}
	}
}

func (v *converter) add(p api.Policy, word string) {
	p.Name = freeName(p.Name, word, func(s string) bool { return v.policies[s] })
	v.policies[p.Name] = true
	v.front = append(v.front, p)
}

func (v *converter) route(r api.PolicyRoute) {
	w := api.PolicyWayOut{Gateway: r.Gateway, Interface: r.Interface, Lines: r.Lines, Site: r.Site, Quality: r.Quality, Normal: r.Normal, Strict: r.Strict}
	if r.Prefer != nil {
		w.Prefer = ptr(api.PolicyWayOutPrefer(*r.Prefer))
	}
	v.add(api.Policy{Name: r.Name, Description: r.Description, Disabled: r.Disabled, From: r.From, To: Str(r.To), Action: api.PolicyActionContinue, Users: r.Users, During: r.During,
		Sources: r.Sources, Destinations: r.Destinations, Services: r.Services, Tags: r.Tags, WayOut: &w}, "route")
}

func senderOf(r api.SourceNat) *api.PolicySender {
	switch {
	case Bool(r.Keep):
		return &api.PolicySender{Use: ptr(api.PolicySenderUseKeep)}
	case Str(r.Address) != "":
		return &api.PolicySender{Use: ptr(api.PolicySenderUseAddress), Address: r.Address}
	}
	return &api.PolicySender{Use: ptr(api.PolicySenderUseOutgoing), Ipv6: r.Ipv6}
}

func (v *converter) senders() {
	c := v.c
	prefix := func(r api.SourceNat) bool { return Str(r.InsidePrefix) != "" || Str(r.OutsidePrefix) != "" }
	broad := func(r api.SourceNat) bool {
		return prefix(r) || len(List(r.Sources))+len(List(r.Destinations))+len(List(r.Services))+len(List(r.Tags)) == 0
	}
	// Those at the end that are for all traffic between zones are standards.
	end := len(c.SourceNat)
	for end > 0 && broad(c.SourceNat[end-1]) {
		end--
	}
	var standards []api.Standard
	translations := slices.Clone(List(c.NetworkTranslations))
	for i, r := range c.SourceNat {
		switch {
		case prefix(r):
			name := freeName(r.Name, "network", func(s string) bool {
				return slices.ContainsFunc(translations, func(t api.NetworkTranslation) bool { return t.Name == s })
			})
			translations = append(translations, api.NetworkTranslation{Name: name, Description: r.Description, Disabled: r.Disabled, From: r.From, To: r.To, Inside: Str(r.InsidePrefix), Outside: Str(r.OutsidePrefix)})
		case i >= end:
			name := freeName(r.Name, "sender", func(s string) bool {
				return slices.ContainsFunc(slices.Concat(standards, List(c.Standards)), func(t api.Standard) bool { return t.Name == s })
			})
			standards = append(standards, api.Standard{Name: name, Description: r.Description, Disabled: r.Disabled, From: r.From, To: r.To, Sender: senderOf(r)})
		default:
			v.add(api.Policy{Name: r.Name, Description: r.Description, Disabled: r.Disabled, From: Str(r.From), To: r.To, Action: api.PolicyActionContinue, Users: r.Users, During: r.During,
				Sources: r.Sources, Destinations: r.Destinations, Services: r.Services, Tags: r.Tags, Sender: senderOf(r)}, "sender")
		}
	}
	if len(standards) > 0 {
		c.Standards = ptr(slices.Concat(List(c.Standards), standards))
	}
	if len(translations) > 0 {
		c.NetworkTranslations = &translations
	}
}

// object finds an address object for one address, or makes it.
func (v *converter) object(address string) string {
	for _, a := range planObjects(*v.c) {
		if a.Name == address || a.Type == api.AddressTypeStatic && slices.Equal(List(a.Values), []string{address}) {
			return a.Name
		}
	}
	taken := func(s string) bool {
		return slices.ContainsFunc(planObjects(*v.c), func(a api.Address) bool { return a.Name == s })
	}
	name := "address-" + strings.Trim(strings.NewReplacer(".", "-", ":", "-", "--", "-").Replace(address), "-")
	name = freeName(name[:min(len(name), 31)], "public", taken)
	v.c.Addresses = append(v.c.Addresses, api.Address{Name: name, Type: api.AddressTypeStatic, Values: &[]string{address}})
	return name
}

// service finds a service object with just these ports, or makes it. entered is
// a port, a range or the name of a service.
func (v *converter) service(entered, protocol string) string {
	known := withServices(*v.c).Services
	named := func(name string) (api.Service, bool) {
		i := slices.IndexFunc(known, func(s api.Service) bool { return s.Name == name })
		if i < 0 {
			return api.Service{}, false
		}
		return known[i], true
	}
	if s, ok := named(entered); ok {
		if s.Protocol == api.ServiceProtocolGroup {
			if part, ok := named(entered + "-" + protocol); ok && slices.Contains(List(s.Members), part.Name) {
				return part.Name
			}
		}
		return entered
	}
	for _, s := range known {
		if string(s.Protocol) == protocol && slices.Equal(List(s.Ports), []string{entered}) {
			return s.Name
		}
	}
	if _, _, err := PortRange(entered); err != nil {
		return entered // a mistake, which the check reports
	}
	name := freeName(protocol+"-"+entered, "port", func(s string) bool { _, ok := named(s); return ok })
	v.c.Services = append(v.c.Services, api.Service{Name: name, Protocol: api.ServiceProtocol(protocol), Ports: &[]string{entered}})
	return name
}

func (v *converter) forward(i int, d api.DestinationNat) {
	to := &api.SendTo{Address: &d.Target, Port: d.TargetPort}
	service := v.service(d.Port, string(d.Protocol))
	if k := v.allowed(i, d); k >= 0 {
		// One policy says it all.
		p := v.c.Policies[k]
		p.SendTo, p.Services, p.Destinations = to, &[]string{service}, nil
		if Str(d.Address) != "" {
			p.Destinations = &[]string{v.object(*d.Address)}
		}
		if p.Description == nil {
			p.Description = d.Description
		}
		v.c.Policies[k] = p
		return
	}
	p := api.Policy{Name: d.Name, Description: d.Description, Disabled: d.Disabled, From: d.From, Action: api.PolicyActionContinue, Users: d.Users, During: d.During,
		Sources: d.Sources, Tags: d.Tags, Services: &[]string{service}, SendTo: to}
	if Str(d.Address) != "" {
		p.Destinations = &[]string{v.object(*d.Address)}
	}
	v.add(p, "forward")
}

// allowed finds the policy that is there only for what a port forward sends in.
// Putting both together changes nothing when they are for the same senders, and
// no other port forward has to do with the same ports or the same server.
func (v *converter) allowed(i int, d api.DestinationNat) int {
	target, ok := oneAddress(d.Target)
	if !ok || Bool(d.Disabled) || len(List(d.Sources))+len(List(d.Tags)) > 0 {
		return -1
	}
	full := withServices(*v.c)
	outside, err := ForwardPorts(full, d)
	if err != nil {
		return -1
	}
	inside := outside
	if t := Str(d.TargetPort); t != "" {
		inside = []string{t}
	}
	for k, o := range v.c.DestinationNat {
		if k == i || o.From != d.From {
			continue
		}
		ports, err := ForwardPorts(full, o)
		if err != nil || o.Target == d.Target || o.Protocol == d.Protocol && slices.ContainsFunc(ports, func(a string) bool {
			return slices.ContainsFunc(outside, func(b string) bool { return portsMeet(a, b) })
		}) {
			return -1
		}
	}
	objects := objectsOf(*v.c)
	found := -1
	for k, p := range v.c.Policies {
		if p.From != d.From || p.To == Firewall || p.To != ZoneOf(Effective(Config{Interfaces: v.c.Interfaces, Zones: v.c.Zones, Routes: v.c.Routes, Addresses: v.c.Addresses, Subnets: v.c.Subnets, Allocations: v.c.Allocations}), target) {
			continue
		}
		dst := List(p.Destinations)
		if len(dst) == 0 {
			continue
		}
		as, single := firewallAddresses(objects, p)
		if single && !slices.Contains(as, target.String()) {
			continue
		}
		// This one is about the server. It has to be the only one, and simple.
		if found >= 0 || !single || len(as) != 1 || Bool(p.Disabled) || p.Action != api.PolicyActionAllow || HasParts(p) ||
			len(List(p.Sources))+len(List(p.Users))+len(List(p.Apps))+len(List(p.Tags)) > 0 ||
			len(portsOf(full, List(p.Services), other(string(d.Protocol)))) > 0 ||
			!slices.Equal(portsOf(full, List(p.Services), string(d.Protocol)), inside) {
			return -1
		}
		found = k
	}
	return found
}

func other(protocol string) string {
	if protocol == "tcp" {
		return "udp"
	}
	return "tcp"
}

func portsMeet(a, b string) bool {
	af, at, err1 := PortRange(a)
	bf, bt, err2 := PortRange(b)
	return err1 != nil || err2 != nil || af <= bt && bf <= at
}

func (v *converter) publish(s api.PublishedService) {
	c := v.c
	pools := List(c.ServerPools)
	pool := PoolOf(s)
	pool.Name = freeName(s.Name, "servers", func(n string) bool {
		return slices.ContainsFunc(pools, func(p api.ServerPool) bool { return p.Name == n })
	})
	c.ServerPools = ptr(append(slices.Clone(pools), pool))

	to := &api.SendTo{Pool: &pool.Name, Mode: ptr(api.SendToMode(s.Mode)), Certificate: s.Certificate, HostNames: s.HostNames, Path: s.Path, RedirectHttp: s.RedirectHttp}
	p := api.Policy{Name: s.Name, Description: s.Description, Disabled: s.Disabled, Action: api.PolicyActionAllow, Sources: s.Sources, Log: s.Log,
		Services: &[]string{v.service(strconv.Itoa(s.Port), "tcp")}, SendTo: to}
	if a := Str(s.Address); a != "" {
		p.Destinations = &[]string{v.object(a)}
	}
	if x := s.Protection; x != nil && x.Mode != nil && *x.Mode != "" || x != nil && (x.Level != nil || len(List(x.Apps))+len(List(x.Exceptions)) > 0) {
		p.WebFirewall = &api.PolicyWebFirewall{Mode: x.Mode}
		if x.Level != nil || len(List(x.Apps))+len(List(x.Exceptions)) > 0 {
			w := api.WebFirewall{}
			if c.WebFirewall != nil {
				w = *c.WebFirewall
			}
			name := freeName(s.Name, "protection", func(n string) bool {
				return slices.ContainsFunc(List(w.Profiles), func(f api.WebFirewallProfile) bool { return f.Name == n })
			})
			w.Profiles = ptr(append(slices.Clone(List(w.Profiles)), api.WebFirewallProfile{Name: name, Level: x.Level, Apps: x.Apps, Exceptions: x.Exceptions}))
			c.WebFirewall = &w
			p.WebFirewall.Profile = &name
		}
	}
	// A policy has one zone where the traffic comes in.
	from := s.From
	if len(from) == 0 {
		from = []string{""}
	}
	for _, z := range from {
		q := p
		q.From = z
		v.add(q, z)
	}
}

// limits makes a bandwidth of each speed limit per device, and policies in front
// of all others that give it to what the devices send and receive.
func (v *converter) limits() {
	c := v.c
	// Each bandwidth takes two of the numbers there are, for both sides.
	room := maxBandwidths - len(bandwidthClasses(Effective(Config{Bandwidths: c.Bandwidths, Policies: c.Policies, RuleSets: c.RuleSets, Standards: c.Standards, Zones: c.Zones})))
	limits := List(c.DeviceLimits)
	for i, l := range limits {
		add := func(name, zone string, objects []string, share api.BandwidthShare) {
			b := api.Bandwidth{Name: freeName(name, "limit", func(s string) bool {
				return slices.ContainsFunc(List(c.Bandwidths), func(b api.Bandwidth) bool { return b.Name == s })
			}), Description: l.Description, DownloadMbit: l.DownloadMbit, UploadMbit: l.UploadMbit, Share: &share}
			disabled, about := l.Disabled, l.Description
			if room < 2 {
				disabled, about = ptr(true), ptr("Off since an update, because there are too many bandwidths")
				b = api.Bandwidth{}
				if bs := List(c.Bandwidths); len(bs) > 0 {
					b = bs[0]
				}
			} else {
				room -= 2
				c.Bandwidths = ptr(append(slices.Clone(List(c.Bandwidths)), b))
			}
			with := List(l.With)
			if len(with) == 0 {
				with = []string{""}
			}
			var who *[]string
			if len(objects) > 0 {
				who = &objects
			}
			for _, w := range with {
				v.add(api.Policy{Name: name, Description: about, Disabled: disabled, From: zone, To: w, Sources: who, Tags: l.Tags, Action: api.PolicyActionContinue, Bandwidth: &b.Name}, "up")
				v.add(api.Policy{Name: name, Description: about, Disabled: disabled, From: w, To: zone, Destinations: who, Tags: l.Tags, Action: api.PolicyActionContinue, Bandwidth: &b.Name, BandwidthFor: ptr(api.PolicyBandwidthForReceiver)}, "in")
			}
		}
		devices := List(l.Devices)
		others := len(List(l.Addresses)) + len(List(l.Zones))
		if room-2*(len(limits)-i-1) < 2*(len(devices)+others) && len(devices) > 1 {
			// Not enough for one each, so their addresses count one by one.
			add(l.Name, "", []string{v.device(l.Name, devices)}, api.BandwidthShareEach)
		} else {
			for _, d := range devices {
				name := l.Name
				if len(devices)+others > 1 {
					name = l.Name[:min(len(l.Name), 15)] + "-" + d[:min(len(d), 15)]
				}
				add(name, "", []string{v.device(d, []string{d})}, api.BandwidthShareTogether)
			}
		}
		if as := List(l.Addresses); len(as) > 0 {
			add(l.Name, "", as, api.BandwidthShareEach)
		}
		for _, z := range List(l.Zones) {
			add(l.Name, z, nil, api.BandwidthShareEach)
		}
	}
}

// device finds an address object that follows just these devices, or makes it.
func (v *converter) device(name string, devices []string) string {
	for _, a := range v.c.Addresses {
		if a.Type == api.AddressTypeDevice && slices.Equal(List(a.Devices), devices) && len(List(a.Kinds))+len(List(a.Systems)) == 0 {
			return a.Name
		}
	}
	name = freeName(name, "device", func(s string) bool {
		return slices.ContainsFunc(planObjects(*v.c), func(a api.Address) bool { return a.Name == s })
	})
	v.c.Addresses = append(v.c.Addresses, api.Address{Name: name, Type: api.AddressTypeDevice, Devices: &devices})
	return name
}
