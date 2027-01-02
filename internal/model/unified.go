package model

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// unified checks the parts of policies that withPolicies takes apart, and what
// they use. c is what people entered, before that. What comes out of it is
// checked where the features are, and entered translates where that is.
func (v *checker) unified(c Config) {
	c = withServices(withAddresses(c))
	zones := byName(c.Zones, func(z api.Zone) string { return z.Name })
	pools := keys(v, "serverPools", List(c.ServerPools), func(p api.ServerPool) string { return p.Name }, nameRE, nameRule)
	c = withClusterProxies(c)
	for _, p := range List(c.ServerPools) {
		if Made(p.Name) {
			pools[p.Name] = p
		}
	}
	proxies := v.reverseProxies(c, pools)
	keys(v, "standards", List(c.Standards), func(s api.Standard) string { return s.Name }, nameRE, nameRule)
	keys(v, "networkTranslations", List(c.NetworkTranslations), func(s api.NetworkTranslation) string { return s.Name }, nameRE, nameRule)
	sets := keys(v, "ruleSets", List(c.RuleSets), func(s api.RuleSet) string { return s.Name }, nameRE, nameRule)
	bandwidths := byName(List(c.Bandwidths), func(b api.Bandwidth) string { return b.Name })
	profiles := map[string]api.WebFirewallProfile{}
	if c.WebFirewall != nil {
		for _, p := range List(c.WebFirewall.Profiles) {
			where := func(f ...string) []string { return append(at("webFirewall", "profiles", p.Name), f...) }
			if _, dup := profiles[p.Name]; dup || !nameRE.MatchString(p.Name) {
				v.add(where("name"), "Give each profile its own name. %s", nameRule)
			}
			profiles[p.Name] = p
			v.protects(api.WebFirewallProtection{Level: p.Level, Apps: p.Apps, Exceptions: p.Exceptions}, where)
		}
	}
	for _, p := range List(c.ServerPools) {
		if Made(p.Name) {
			continue
		}
		where := func(f ...string) []string { return append(at("serverPools", p.Name), f...) }
		if p.Kubernetes != nil {
			v.follows(p, where)
		} else if len(p.Servers) == 0 {
			v.add(where("servers"), "Add a server")
		}
		v.poolOf(p, where)
	}
	for _, s := range List(c.Standards) {
		p := func(f ...string) []string { return append(at("standards", s.Name), f...) }
		if Str(s.From) != "" {
			ref(v, zones, "zone", *s.From, p("from"))
		}
		if s.To != Firewall {
			ref(v, zones, "zone", s.To, p("to"))
		} else if s.Sender != nil || s.WayOut != nil || s.Ips != nil || Str(s.Bandwidth) != "" {
			v.add(p("to"), "Traffic to the firewall itself only has settings for the log")
		}
		if s.Sender != nil {
			v.sender(*s.Sender, p)
		}
		if s.WayOut != nil {
			if Str(s.From) == "" {
				v.add(p("from"), "Choose the zone whose traffic takes this way out")
			}
			v.leavesTo(c, *s.WayOut, s.To, p)
		}
		if s.Ips != nil && *s.Ips != "" && !s.Ips.Valid() {
			v.add(p("ips"), "Choose detect, block or off")
		}
		v.keyword(s.LogKeyword, p("logKeyword"))
		if n := Str(s.Bandwidth); n != "" {
			ref(v, bandwidths, "bandwidth", n, p("bandwidth"))
		}
	}
	for i, p := range c.Policies {
		where := func(f ...string) []string { return append(at("policies", p.Name), f...) }
		if p.Action == api.PolicyActionApply {
			ref(v, sets, "rule set", Str(p.RuleSet), where("ruleSet"))
			if p.From == "" || p.To == "" {
				v.add(where("from"), "Choose the zones between which the rule set applies")
			}
			ref(v, zones, "zone", p.From, where("from"))
			if p.To != Firewall {
				ref(v, zones, "zone", p.To, where("to"))
			}
			if len(List(p.Sources))+len(List(p.Destinations))+len(List(p.Services))+len(List(p.Apps))+len(List(p.Users))+len(List(p.Tags))+len(List(p.Dscp))+len(List(p.During)) > 0 || HasParts(p) || p.Ips != nil || p.Antivirus != nil || Str(p.WebFilter) != "" {
				v.add(where("action"), "What a rule set is about stands in its own policies. Here only the zones count")
			}
			continue
		}
		if Str(p.RuleSet) != "" {
			v.add(where("ruleSet"), "Only the action apply uses a rule set")
		}
		v.parts(c, p, pools, proxies, profiles, where)
		v.appsBefore(c.Policies[:i], p, where)
	}
	for _, s := range List(c.RuleSets) {
		inside := func(f ...string) []string { return append(at("ruleSets", s.Name, "policies"), f...) }
		seen := map[string]bool{}
		for _, p := range s.Policies {
			if !nameRE.MatchString(p.Name) || seen[p.Name] {
				v.add(inside(p.Name, "name"), "Give each policy its own name. %s", nameRule)
			}
			seen[p.Name] = true
			if p.Action == api.PolicyActionApply {
				v.add(inside(p.Name, "action"), "A rule set cannot apply another one")
			}
			for f, z := range map[string]string{"from": p.From, "to": p.To} {
				if z != "" && (f == "from" || z != Firewall) {
					ref(v, zones, "zone", z, inside(p.Name, f))
				}
			}
			if !slices.ContainsFunc(c.Policies, func(a api.Policy) bool { return a.Action == api.PolicyActionApply && Str(a.RuleSet) == s.Name }) {
				p.From, p.To = "any", "any" // the rest shows once it is applied
				v.parts(c, p, pools, proxies, profiles, func(f ...string) []string { return inside(append(at(p.Name), f...)...) })
			}
		}
	}
}

func (v *checker) keyword(k *string, path []string) {
	if s := Str(k); s != "" && (len(s) > 40 || strings.ContainsAny(s, " \t\"")) {
		v.add(path, "Use one word of up to 40 characters")
	}
}

func (v *checker) parts(c Config, p api.Policy, pools map[string]api.ServerPool, proxies map[string]api.ReverseProxy, profiles map[string]api.WebFirewallProfile, where func(...string) []string) {
	p, where, ok := v.proxied(c, p, proxies, where)
	if !ok {
		return
	}
	goesOn := p.Action == api.PolicyActionContinue
	v.keyword(p.LogKeyword, where("logKeyword"))
	v.guard(p, where)
	v.marksAndBandwidth(c, p, where)
	if goesOn {
		if !Bool(p.Log) && p.SendTo == nil && p.Sender == nil && p.WayOut == nil && Str(p.Bandwidth) == "" && p.Guard == nil {
			v.add(where("action"), "Without a log entry, limits, server, sender, way out or bandwidth this does nothing")
		}
		for f, set := range map[string]bool{"apps": len(List(p.Apps)) > 0 && Str(p.Bandwidth) == "", "setTag": Str(p.SetTag) != "", "addSourceTo": Str(p.AddSourceTo) != "", "ips": p.Ips != nil, "antivirus": p.Antivirus != nil, "blockFileTypes": len(List(p.BlockFileTypes)) > 0} {
			if set {
				v.add(where(f), "This goes with the decision, so it needs the action allow, deny or reject")
			}
		}
	} else if p.From == "" {
		v.add(where("from"), "Choose the zone where the traffic comes in")
	}
	if !goesOn && p.Action != api.PolicyActionAllow && (p.SendTo != nil || p.Sender != nil || p.WayOut != nil) {
		v.add(where("action"), "Traffic that is refused goes nowhere, so it has no server, sender or way out")
	}
	if len(List(p.Apps)) > 0 && (p.SendTo != nil || p.Sender != nil || p.WayOut != nil) {
		v.add(where("apps"), "The app shows only after the connection has its server, sender and way out. Choose by service instead")
	}
	if Str(p.WebFilter) != "" {
		switch f := where("webFilter"); {
		case p.Action != api.PolicyActionAllow:
			v.add(f, "A web filter chooses among websites that are allowed, so it needs the action allow")
		case p.To == Firewall:
			v.add(f, "Traffic to the firewall itself goes to no website")
		case p.SendTo != nil || p.Sender != nil || p.WayOut != nil:
			v.add(f, "The website shows only after the connection has its server, sender and way out. Set those in a policy with the action continue, or for all traffic between the zones")
		}
	}
	if p.To == Firewall && (p.SendTo != nil || p.Sender != nil || p.WayOut != nil) {
		v.add(where("to"), "Choose the zone where the traffic goes. With a server that can be left empty")
	}
	if p.Sender != nil {
		v.sender(*p.Sender, where)
		if ServersZone(c, p) == "" {
			v.add(where("to"), "Choose the zone where the traffic leaves")
		}
	}
	if p.WayOut != nil {
		if p.SendTo != nil {
			v.add(where("wayOut"), "A server is reached the way the routing table says")
		}
		if p.From == "" {
			v.add(where("from"), "Choose the zone whose traffic takes this way out")
		}
		v.leavesTo(c, *p.WayOut, p.To, where)
	}
	if p.WebFirewall != nil {
		if p.SendTo == nil || Str(p.SendTo.Pool) == "" {
			v.add(where("webFirewall"), "Send the traffic to a pool of servers. The firewall has to answer for them to look into requests")
		}
		if n := Str(p.WebFirewall.Profile); n != "" {
			ref(v, profiles, "profile", n, where("webFirewall", "profile"))
		}
	}
	if p.SignIn != nil && (p.SendTo == nil || Str(p.SendTo.Pool) == "") {
		v.add(where("signIn"), "Send the traffic to a pool of servers. The firewall has to answer for them to show a sign-in page")
	}
	if p.SendTo == nil {
		if p.To == "" && !goesOn {
			v.add(where("to"), "Choose the zone where the traffic goes")
		}
		return
	}
	v.sendTo(c, p, pools, where)
}

func (v *checker) sendTo(c Config, p api.Policy, pools map[string]api.ServerPool, where func(...string) []string) {
	s := *p.SendTo
	address, pool := Str(s.Address), Str(s.Pool)
	switch {
	case address != "" && pool != "":
		v.add(where("sendTo", "pool"), "Choose an address or a pool, not both")
		return
	case address == "" && pool == "":
		v.add(where("sendTo", "address"), "Choose an address or a pool of servers")
		return
	}
	objects := objectsOf(c)
	dests, single := firewallAddresses(objects, p)
	if !single {
		v.add(where("destinations"), "With a server these are the addresses of the firewall that the sender uses. Choose objects with single, fixed addresses")
	}
	tcp, udp := portsOf(c, List(p.Services), "tcp"), portsOf(c, List(p.Services), "udp")
	if p.From == "" {
		v.add(where("from"), "Choose the zone where the traffic comes in")
	}
	if pool != "" {
		ref(v, pools, "load balancer", pool, where("sendTo", "pool"))
		if Str(s.Port) != "" {
			v.add(where("sendTo", "port"), "The servers of the pool have their own ports")
		}
		if from, to, err := PortRange(strings.Join(tcp, ",")); err != nil || from != to {
			v.add(where("services"), "Choose a service with one tcp port, where the firewall answers for the pool")
		}
		if p.Action == api.PolicyActionContinue {
			v.add(where("action"), "The firewall answers for the pool itself, so choose allow")
		}
		for f, set := range map[string]bool{"tags": len(List(p.Tags)) > 0, "dscp": len(List(p.Dscp)) > 0, "bandwidth": Str(p.Bandwidth) != "", "during": len(List(p.During)) > 0, "setTag": Str(p.SetTag) != "",
			"addSourceTo": Str(p.AddSourceTo) != "", "sender": p.Sender != nil, "ips": p.Ips != nil && *p.Ips != api.IpsModeOff, "antivirus": p.Antivirus != nil && *p.Antivirus != "", "blockFileTypes": len(List(p.BlockFileTypes)) > 0, "tls": Tls(p) != "", "ai": p.Ai != nil && *p.Ai != "", "tenantRestriction": Str(p.TenantRestriction) != ""} {
			if set {
				v.add(where(f), "This does not work with a pool, because the firewall answers for the servers itself. Use the web firewall, or send to one address")
			}
		}
		if len(List(p.Users)) > 0 && (p.SignIn == nil || !Bool(p.SignIn.Enabled)) {
			v.add(where("users"), "Turn on sign-in, so that the firewall can ask visitors who they are")
		}
		return
	}
	for f, set := range map[string]bool{"certificate": Str(s.Certificate) != "", "hostNames": len(List(s.HostNames)) > 0, "path": Str(s.Path) != "", "redirectHttp": Bool(s.RedirectHttp), "mode": s.Mode != nil && *s.Mode != ""} {
		if set {
			v.add(where("sendTo", f), "Only with a pool does the firewall answer for the servers. Put the server in a pool for this")
		}
	}
	target, ok := oneAddress(address)
	if !ok {
		v.add(where("sendTo", "address"), "%q is not an IP address", address)
		return
	}
	for _, d := range dests {
		if a, err := netip.ParseAddr(d); err == nil && a.Is4() != target.Is4() {
			v.add(where("destinations"), "%s and the server must both be IPv4 or both IPv6", d)
		}
	}
	if len(tcp)+len(udp) == 0 {
		v.add(where("services"), "Choose the tcp or udp services to forward")
	}
	if t := Str(s.Port); t != "" {
		one := func(l []string) bool { return len(l) == 0 || len(l) == 1 && !strings.Contains(l[0], "-") }
		if from, to, err := PortRange(t); err != nil || from != to {
			v.add(where("sendTo", "port"), "%q is not a port", t)
		} else if !one(tcp) || !one(udp) {
			v.add(where("sendTo", "port"), "Only a single port can be changed. Leave this empty for a range or several ports")
		}
	}
	if p.Action == api.PolicyActionAllow && ServersZone(c, p) == "" {
		v.add(where("to"), "Choose the zone of the server. Nothing tells in which one %s is", address)
	}
}

func (v *checker) sender(s api.PolicySender, where func(...string) []string) {
	use := api.PolicySenderUse("")
	if s.Use != nil {
		use = *s.Use
	}
	switch {
	case !use.Valid():
		v.add(where("sender", "use"), "Choose outgoing, address or keep")
	case use == api.PolicySenderUseAddress && Str(s.Address) == "":
		v.add(where("sender", "address"), "Enter the address to use")
	case use != api.PolicySenderUseAddress && Str(s.Address) != "":
		v.add(where("sender", "address"), "Only the choice address uses this")
	case use != api.PolicySenderUseOutgoing && Bool(s.Ipv6):
		v.add(where("sender", "ipv6"), "Only the choice outgoing uses this")
	}
}

// leavesTo checks that a way out leads to the zone that the policy is about.
// Otherwise the policy would send its traffic where it does not count.
func (v *checker) leavesTo(c Config, w api.PolicyWayOut, zone string, where func(...string) []string) {
	if zone == "" || Bool(w.Normal) {
		return
	}
	var ifs []string
	if a, err := netip.ParseAddr(Str(w.Gateway)); err == nil {
		ifs = append(ifs, GatewayInterface(c, a))
	}
	if i := Str(w.Interface); i != "" {
		ifs = append(ifs, i)
	}
	for _, z := range c.Zones {
		for _, i := range ifs {
			if i != "" && z.Name != zone && slices.Contains(z.Interfaces, i) {
				v.add(where("wayOut"), "This way out leaves through %s, which is in zone %s and not in %s", i, z.Name, zone)
			}
		}
	}
}

// appsBefore refuses a part that depends on what an earlier policy about apps
// decides, because the app is not known by then.
func (v *checker) appsBefore(earlier []api.Policy, p api.Policy, where func(...string) []string) {
	if p.Sender == nil && p.WayOut == nil || Bool(p.Disabled) {
		return
	}
	for _, o := range active(earlier) {
		if len(List(o.Apps)) > 0 && meets(o.From, p.From) && meets(o.To, p.To) && o.Action == api.PolicyActionAllow {
			v.add(where("name"), "Put this above %s. That one looks at the app, which shows only after the sender and the way out are chosen", o.Name)
			return
		}
	}
}

// entered translates where a problem is from the effective configuration to
// what people entered. Problems in made parts belong to their policy.
func entered(c Config, path []string) []string {
	if len(path) < 2 {
		return path
	}
	if path[0] == "publishedServices" && OfPortal(path[1]) {
		return portalEntered(path)
	}
	legacy := func(in Config) bool {
		switch path[0] {
		case "sourceNat":
			return slices.ContainsFunc(in.SourceNat, func(r api.SourceNat) bool { return r.Name == path[1] })
		case "destinationNat":
			return slices.ContainsFunc(in.DestinationNat, func(r api.DestinationNat) bool { return r.Name == path[1] })
		case "policyRoutes":
			return slices.ContainsFunc(List(in.PolicyRoutes), func(r api.PolicyRoute) bool { return r.Name == path[1] })
		case "publishedServices":
			return slices.ContainsFunc(List(in.PublishedServices), func(r api.PublishedService) bool { return r.Name == path[1] })
		}
		return path[0] != "policies" && path[0] != "addresses" && path[0] != "services" || !Made(path[1])
	}
	if legacy(c) {
		return path
	}
	name, rest := path[1], path[2:]
	field := ""
	if len(rest) > 0 {
		field = rest[0]
	}
	place := func(policy string) []string {
		if a, rule, ok := strings.Cut(PolicyOf(policy), "."); ok {
			for _, p := range c.Policies {
				if p.Name == a {
					return at("ruleSets", Str(p.RuleSet), "policies", rule)
				}
			}
		}
		return at("policies", PolicyOf(policy))
	}
	under := func(base []string, part string, own ...string) []string {
		if slices.Contains(own, field) {
			return append(append(base, part), rest...)
		}
		return append(base, rest...)
	}
	switch path[0] {
	case "sourceNat":
		if n, ok := strings.CutPrefix(name, translationPrefix); ok {
			if new, ok := map[string]string{"insidePrefix": "inside", "outsidePrefix": "outside"}[field]; ok {
				return at("networkTranslations", n, new)
			}
			return append(at("networkTranslations", n), rest...)
		}
		base := place(name)
		if n, ok := strings.CutPrefix(name, standardPrefix); ok {
			base = at("standards", n)
		}
		return under(base, "sender", "address", "ipv6")
	case "policyRoutes":
		base := place(name)
		if n, ok := strings.CutPrefix(name, standardPrefix); ok {
			base = at("standards", n)
		}
		return under(base, "wayOut", "gateway", "interface", "lines", "site", "prefer", "quality", "normal", "strict")
	case "destinationNat":
		switch field {
		case "address":
			return append(place(name), "destinations")
		case "port", "protocol":
			return append(place(name), "services")
		case "target":
			return append(place(name), "sendTo", "address")
		case "targetPort":
			return append(place(name), "sendTo", "port")
		}
	case "publishedServices":
		p := policyAt(c, PolicyOf(name))
		switch field {
		case "address":
			return append(place(name), "destinations")
		case "port":
			return append(place(name), "services")
		case "pool":
			if s := SentTo(c, p); s != nil {
				return append(at("serverPools", Str(s.Pool)), rest[1:]...)
			}
		case "servers", "serverTls", "balance", "sticky", "healthPath", "healthSeconds":
			if s := SentTo(c, p); s != nil {
				return append(at("serverPools", Str(s.Pool)), rest...)
			}
		case "protection":
			if p.WebFirewall != nil && Str(p.WebFirewall.Profile) != "" && len(rest) > 1 && rest[1] != "mode" {
				return append(at("webFirewall", "profiles", *p.WebFirewall.Profile), rest[1:]...)
			}
			return append(append(place(name), "webFirewall"), rest[1:]...)
		}
		if p.SendTo != nil && Str(p.SendTo.ReverseProxy) != "" && slices.Contains([]string{"mode", "certificate", "certificates", "hostNames", "path", "redirectHttp"}, field) {
			return append(at("reverseProxies", *p.SendTo.ReverseProxy), rest...)
		}
		return under(place(name), "sendTo", "mode", "certificate", "hostNames", "path", "redirectHttp")
	}
	return append(place(name), rest...)
}

// policyAt finds a policy of the effective configuration in what people
// entered, also inside a rule set.
func policyAt(c Config, name string) api.Policy {
	for _, p := range withSets(c).Policies {
		if p.Name == name {
			return p
		}
	}
	return api.Policy{}
}
