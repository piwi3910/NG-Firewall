package review

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	access     = api.SecurityCheckResultAreaAccess
	passing    = api.SecurityCheckResultAreaTraffic
	protection = api.SecurityCheckResultAreaProtection
	upkeep     = api.SecurityCheckResultAreaUpkeep
)

// checks count for the score. A name must stay the same, because people accept
// findings by it. One that asks for a feature that not everybody wants is of low
// importance.
var checks = []check{
	{"management-from-internet", access, high, "The internet cannot reach the web interface or SSH of the firewall", (*reviewer).management},
	{"service-from-internet", access, high, "The internet cannot use the DNS, time, SNMP, RADIUS and API services of the firewall", (*reviewer).services},
	{"two-factor", access, high, "Everyone who manages the firewall with a password also needs a second factor", (*reviewer).twoFactor},
	{"portal-two-factor", access, high, "Everyone on the SSL VPN portal needs a second factor", (*reviewer).portalTwoFactor},
	{"open-sign-in", access, high, "Outside sign-in services only let in your own people", (*reviewer).providers},
	{"endless-token", access, medium, "API keys that can change the firewall have an end date", (*reviewer).tokens},
	{"long-session", access, low, "Who signs in has to do it again after a day", (*reviewer).sessions},
	{"own-certificate", access, low, "The web interface has a certificate that browsers trust", (*reviewer).certificate},

	{"open-to-internet", passing, high, "No policy lets the whole internet in without limits", (*reviewer).openToInternet},
	{"dangerous-port", passing, high, "No remote desktop, file share or database is open to the internet", (*reviewer).dangerousPorts},
	{"plain-website", passing, medium, "Published websites are encrypted", (*reviewer).plainWebsites},
	{"unencrypted", passing, medium, "No policy is there for programs that send passwords without encryption", (*reviewer).unencrypted},
	{"machine-other-addresses", passing, medium, "Virtual machines cannot pose as other devices", (*reviewer).machines},
	{"no-limits-inside", passing, low, "Networks inside only reach what they need from each other", (*reviewer).inside},
	{"virtual-function", passing, low, "No container has a network adapter that bypasses the firewall", (*reviewer).virtualFunctions},

	{"incoming-not-inspected", protection, medium, "Traffic that comes in from the internet is checked for attacks", (*reviewer).incoming},
	{"outgoing-not-inspected", protection, medium, "Traffic to the internet is checked for attacks", (*reviewer).outgoing},
	{"no-threat-blocking", protection, medium, "Known dangerous addresses are blocked", (*reviewer).threats},
	{"no-attacker-blocking", protection, medium, "Who tries passwords from the internet is blocked", (*reviewer).attackers},
	{"no-dns-filter", protection, low, "Names of malware and phishing sites are filtered", (*reviewer).dnsFilter},
	{"plain-dns", protection, low, "Questions of the firewall about names are encrypted", (*reviewer).plainDNS},
	{"weak-encryption", protection, medium, "Connections of the firewall use strong encryption", (*reviewer).encryption},
	{"weak-snmp", protection, low, "SNMP is encrypted", (*reviewer).snmp},
	{"open-routing", protection, medium, "Routers on the internet have to prove who they are", (*reviewer).bgp},

	{"host-device", protection, low, "Containers and virtual machines have no direct access to hardware", (*reviewer).hostDevices},

	{"no-updates", upkeep, high, "The firewall looks for updates, and has all that fix security problems", (*reviewer).updates},
	{"no-alerts", upkeep, medium, "Somebody gets a message when something is wrong", (*reviewer).alerts},
	{"no-backup", upkeep, medium, "The configuration is copied to another place", (*reviewer).backups},
	{"not-logged", upkeep, low, "Connections from the internet are logged", (*reviewer).logged},
	{"log-only-here", upkeep, low, "The log is also kept somewhere else", (*reviewer).logElsewhere},
}

func (r *reviewer) outside(zone string) bool { return slices.Contains(r.internet, zone) }

// reach is how one zone gets to a port of the firewall.
type reach struct {
	policy string // that allows it, or empty for the access of the zone
}

// reaches finds out whether anybody in zone gets to a port of the firewall
// itself. Policies come first, then what the zone may use.
func (r *reviewer) reaches(zone string, protocol api.ServiceProtocol, port int, service api.ZoneAccess) (reach, bool) {
	for _, p := range r.policies {
		if p.From != zone || p.To != model.Firewall || !model.DecidesAbout(r.c, p, protocol, port) {
			continue
		}
		some := r.narrowed(p)
		switch p.Action {
		case api.PolicyActionAllow:
			if !some {
				return reach{p.Name}, true
			}
		case api.PolicyActionDeny, api.PolicyActionReject:
			if !some && len(model.List(p.During)) == 0 {
				return reach{}, false
			}
		}
	}
	for _, z := range r.c.Zones {
		if z.Name == zone && slices.Contains(model.List(z.Access), service) {
			return reach{}, true
		}
	}
	return reach{}, false
}

// closeAccess takes a service of the firewall away from a zone.
func closeAccess(zone string, services ...api.ZoneAccess) func(c *model.Config) {
	return func(c *model.Config) {
		for i, z := range c.Zones {
			if z.Name == zone {
				l := slices.DeleteFunc(slices.Clone(model.List(z.Access)), func(a api.ZoneAccess) bool { return slices.Contains(services, a) })
				c.Zones[i].Access = &l
			}
		}
	}
}

// opened reports the services of the firewall itself that zone gets to.
func (r *reviewer) opened(zone, of string, importance api.Importance, title, text string, services []api.ZoneAccess, by []reach) {
	f := found{of: of, importance: importance, title: title, path: []string{"zones", zone, "access"}}
	var policies []string
	for _, b := range by {
		if b.policy != "" && !slices.Contains(policies, b.policy) {
			policies = append(policies, b.policy)
		}
	}
	if len(policies) > 0 {
		f.path = r.where(policies[0])
		text += " The policy " + words(policies) + " allows it. Name the addresses in it that need this, or turn it off."
	} else {
		var names []string
		for _, s := range services {
			names = append(names, string(s))
		}
		f.fix = fmt.Sprintf("Take %s away from zone %s", words(names), zone)
		f.do = closeAccess(zone, services...)
		if locksOut(r.c, f.do) {
			f.fix, f.do = "", nil
			text += " This is the only way to the web interface and the command line, so give another zone or a VPN access first."
		}
	}
	f.text = text
	r.addOutside(zone, f)
}

// addOutside reports something about a zone where the internet comes in. Behind
// another router, only its network surely gets there.
func (r *reviewer) addOutside(zone string, f found) {
	if r.behind[zone] {
		if f.importance = low; strings.HasPrefix(f.title, "Everyone") {
			f.importance = medium
		}
		f.title = strings.Replace(f.title, "Everyone on the internet", "Everyone in the network of the router before it", 1)
		f.title = strings.Replace(f.title, "open to the internet", "open to the network of the router before it", 1)
		f.text = "Zone " + zone + " has private addresses, so the internet gets here only if the router before this firewall passes it on. " + f.text
	}
	r.add(f)
}

func (r *reviewer) management() bool {
	only := model.ApiZones(r.c)
	for _, z := range r.internet {
		var open []api.ZoneAccess
		var by []reach
		if x, ok := r.reaches(z, api.ServiceProtocolTcp, model.WebPort(r.c), api.ZoneAccessHttps); ok && !slices.Contains(only, z) {
			open, by = append(open, api.ZoneAccessHttps), append(by, x)
		}
		if x, ok := r.reaches(z, api.ServiceProtocolTcp, 22, api.ZoneAccessSsh); ok {
			open, by = append(open, api.ZoneAccessSsh), append(by, x)
		}
		if len(open) > 0 {
			r.opened(z, z, high, "Everyone on the internet can open the sign-in of this firewall",
				"One guessed or stolen password, or one fault in it, gives the whole network away. Manage the firewall from inside or through a VPN.", open, by)
		}
	}
	return len(r.internet) > 0
}

func (r *reviewer) services() bool {
	only := model.ApiZones(r.c)
	for _, z := range r.internet {
		if x, ok := r.reaches(z, api.ServiceProtocolUdp, 53, api.ZoneAccessDns); ok {
			r.opened(z, "dns-"+z, high, "The DNS service of the firewall is open to the internet",
				"Others use open DNS servers to flood somebody else, and your line and address are part of it.", []api.ZoneAccess{api.ZoneAccessDns}, []reach{x})
		}
		if x, ok := r.reaches(z, api.ServiceProtocolUdp, 123, api.ZoneAccessNtp); ok {
			r.opened(z, "ntp-"+z, medium, "The time service of the firewall is open to the internet",
				"Few networks need that, and every open service can be attacked.", []api.ZoneAccess{api.ZoneAccessNtp}, []reach{x})
		}
		if x, ok := r.reaches(z, api.ServiceProtocolTcp, model.WebPort(r.c), api.ZoneAccessApi); ok && slices.Contains(only, z) {
			r.opened(z, "api-"+z, medium, "The API of the firewall is open to the internet",
				"Nothing works there without an API key, but one that leaks is then enough from everywhere. Let programs in through a VPN, or limit each key to its source addresses.", []api.ZoneAccess{api.ZoneAccessApi}, []reach{x})
		}
		if s := snmp(r.c); s != nil && slices.Contains(model.List(s.Zones), z) && len(model.List(s.Sources)) == 0 {
			r.addOutside(z, found{of: "snmp-" + z, importance: high, title: "Everyone on the internet can ask this firewall over SNMP",
				text: "It tells a lot about your network. Choose the addresses that may ask, or only zones inside.", path: []string{"telemetry", "snmp"}})
		}
		if model.RadiusOn(r.c) && slices.Contains(model.List(model.RadiusSettings(r.c).From), z) {
			r.addOutside(z, found{of: "radius-" + z, importance: high, title: "The RADIUS server is open to the internet",
				text: "RADIUS hardly protects itself. Offer it only to zones with your access points and switches.", path: []string{"radius", "from"}})
		}
	}
	return len(r.internet) > 0
}

func (r *reviewer) twoFactor() bool {
	var all, without []string
	for _, u := range r.c.Users {
		if model.Off(u) || model.Str(u.Password) == "" || model.UserRights(r.c, u.Name, model.GroupsOf(r.c, u.Name))&(model.Operate|model.Manage) == 0 {
			continue
		}
		all = append(all, u.Name)
		if model.Str(u.TwoFactor) == "" {
			without = append(without, u.Name)
		}
	}
	if len(without) > 0 && !model.Bool(r.c.SignIn.RequireTwoFactor) {
		f := found{importance: medium, title: "A password is enough to manage this firewall",
			text: words(without) + " can sign in without a second factor. With one, a stolen password is not enough. Everyone without it sets it up at the next sign-in, with an app on the phone.",
			path: []string{"signIn", "requireTwoFactor"}, fix: "Ask everyone for a second factor",
			do: func(c *model.Config) { c.SignIn.RequireTwoFactor = model.Ptr(true) }}
		for _, z := range r.internet {
			if _, open := r.reaches(z, api.ServiceProtocolTcp, model.WebPort(r.c), api.ZoneAccessHttps); open {
				f.importance = high
			}
		}
		r.add(f)
	}
	return len(all) > 0
}

func (r *reviewer) providers() bool {
	applies := false
	for _, p := range model.Providers(r.c) {
		// With the others, only people of one organisation have an account.
		if model.Bool(p.Disabled) || !model.Google(p) {
			continue
		}
		applies = true
		if model.Str(p.DefaultGroup) == "" || len(model.List(p.Domains)) > 0 {
			continue
		}
		f := found{of: p.Name, importance: medium, title: "Anyone with an account at " + p.Name + " can sign in here",
			text: "Everybody can make such an account, and becomes a member of the group " + *p.DefaultGroup + ". Name the mail domains of your own people.", path: []string{"signIn", "providers", p.Name, "domains"}}
		for _, g := range r.c.Groups {
			if g.Name == *p.DefaultGroup && g.Role != nil && *g.Role != "" {
				f.importance = high
				f.text = "Everybody can make such an account, and becomes a member of the group " + g.Name + ", which has the role " + string(*g.Role) + ". Name the mail domains of your own people."
			}
		}
		r.add(f)
	}
	return applies
}

func (r *reviewer) tokens() bool {
	applies := false
	for _, u := range r.c.Users {
		if model.Off(u) {
			continue
		}
		for _, t := range model.List(u.Tokens) {
			if model.Bool(t.Disabled) {
				continue
			}
			role := t.Role
			if role == nil || *role == "" {
				role = u.Role
			}
			if model.RightsOf(role)&(model.Operate|model.Manage) == 0 || model.Bool(t.Approval) {
				continue
			}
			applies = true
			if model.Str(t.Expires) == "" {
				r.add(found{of: u.Name + "-" + safe(t.Name), importance: medium, title: "The API key " + t.Name + " of " + u.Name + " never ends",
					text: "Whoever finds it can change this firewall, also years from now. Give it an end date.", path: []string{"users", u.Name}})
			}
		}
	}
	return applies
}

// safe makes a part of an id from free text.
func safe(s string) string {
	return strings.Map(func(c rune) rune {
		if c < 128 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-", c)) {
			return c
		}
		return '-'
	}, s)
}

func (r *reviewer) sessions() bool {
	if h := model.Int(r.c.SignIn.SessionHours); h > 24 {
		r.add(found{importance: low, title: fmt.Sprintf("A sign-in lasts %d hours", h), text: "A computer that somebody leaves open can change the firewall all that time.",
			path: []string{"signIn", "sessionHours"}, fix: "Ask again after 12 hours", do: func(c *model.Config) { c.SignIn.SessionHours = nil }})
	}
	return true
}

func (r *reviewer) certificate() bool {
	if model.Str(r.c.System.Certificate) == "" {
		r.add(found{importance: low, title: "Browsers warn about the web interface",
			text: "The firewall made its certificate itself. People get used to the warning, and then don't notice somebody in between. Request a certificate for its name and choose it here.", path: []string{"system", "certificate"}})
	}
	return true
}

// incomingPolicies lists the policies that let the internet in.
func (r *reviewer) incomingPolicies() []api.Policy {
	var out []api.Policy
	for _, p := range r.policies {
		if p.Action == api.PolicyActionAllow && r.outside(p.From) && p.To != model.Firewall && !r.outside(model.ServersZone(r.c, p)) {
			out = append(out, p)
		}
	}
	return out
}

func limited(p api.Policy) bool { return len(model.List(p.Sources))+len(model.List(p.Users)) > 0 }

func (r *reviewer) openToInternet() bool {
	for _, p := range r.incomingPolicies() {
		if limited(p) || p.SendTo != nil || len(model.List(p.Services))+len(model.List(p.Apps)) > 0 {
			continue
		}
		title, text := "Policy "+p.Name+" lets the whole internet in", "Everyone reaches everything in zone "+p.To+", as far as your addresses can be reached from outside. With IPv6 that is every device."
		if d := model.List(p.Destinations); len(d) > 0 {
			title, text = "Policy "+p.Name+" opens every port of "+some(d), "The whole internet reaches each program that runs there."
		}
		r.add(found{of: p.Name, importance: high, title: title, text: text + " Name the services and addresses it is for.", path: r.where(p.Name), fix: "Turn the policy off", do: r.turnOff(p.Name)})
	}
	return len(r.internet) > 0
}

// turnOff disables a policy, or returns nil for one in a rule set, which can
// be in use elsewhere.
func (r *reviewer) turnOff(name string) func(c *model.Config) {
	if strings.Contains(name, ".") {
		return nil
	}
	return func(c *model.Config) {
		if p := policy(c, name); p != nil {
			p.Disabled = model.Ptr(true)
		}
	}
}

var dangerous = []struct {
	port       int
	name       string
	importance api.Importance
}{
	{3389, "remote desktop", high}, {445, "file shares", high}, {139, "file shares", high}, {23, "telnet", high}, {5900, "screen sharing (VNC)", high},
	{1433, "the database SQL Server", high}, {1521, "the database Oracle", high}, {3306, "the database MySQL", high}, {5432, "the database PostgreSQL", high}, {6379, "the database Redis", high},
	{9200, "the database Elasticsearch", high}, {27017, "the database MongoDB", high}, {2375, "Docker", high}, {623, "the remote control of servers (IPMI)", high},
	{21, "FTP, which does not encrypt passwords", medium}, {22, "SSH", low},
}

func (r *reviewer) dangerousPorts() bool {
	for _, p := range r.incomingPolicies() {
		services := model.List(p.Services)
		if limited(p) || len(services) == 0 || len(model.List(p.Apps)) > 0 {
			continue
		}
		ports := model.PortsOf(r.c, services)
		importance, names := low, []string{}
		for _, d := range dangerous {
			open := ports.Has(api.ServiceProtocolTcp, d.port) || d.port == 623 && ports.Has(api.ServiceProtocolUdp, d.port)
			// Another port outside does not hide it for long.
			if s := p.SendTo; s != nil {
				if n := model.Str(s.Port); n != "" {
					open = n == fmt.Sprint(d.port)
				}
			}
			if open && !slices.Contains(names, d.name) {
				names = append(names, d.name)
				if rank[d.importance] < rank[importance] {
					importance = d.importance
				}
			}
		}
		if len(names) > 0 {
			r.add(found{of: p.Name, importance: importance, title: "The internet reaches " + some(names),
				text: "Policy " + p.Name + " allows it from anywhere. Programs look for this all day and try passwords and known faults. Reach it through a VPN, or name the addresses that may use it.", path: r.where(p.Name)})
		}
	}
	return len(r.internet) > 0
}

func (r *reviewer) portalTwoFactor() bool {
	p, on := model.Portal(r.c)
	if on && model.Bool(p.WithoutTwoFactor) {
		r.add(found{importance: high, title: "A password is enough for the SSL VPN portal",
			text: "Whoever gets hold of a password opens what its user may open inside. With a second factor that is not enough. Everyone without one sets it up at the next visit, with an app on the phone.",
			path: []string{"portal", "withoutTwoFactor"}, fix: "Ask everyone for a second factor",
			do: func(c *model.Config) { c.Portal.WithoutTwoFactor = nil }})
	}
	return on
}

func (r *reviewer) plainWebsites() bool {
	applies := false
	for _, p := range r.incomingPolicies() {
		if p.SendTo == nil || model.Str(p.SendTo.Pool) == "" {
			continue
		}
		applies = true
		if model.PublishMode(*p.SendTo) == api.PublishedServiceModeHttp {
			r.add(found{of: p.Name, importance: medium, title: "The website of policy " + p.Name + " is not encrypted",
				text: "Everyone on the way reads what visitors see and type. Give it a certificate, which the firewall can request by itself for free.", path: r.where(p.Name, "sendTo", "certificate")})
		}
	}
	return applies
}

func (r *reviewer) unencrypted() bool {
	for _, p := range r.policies {
		services := model.List(p.Services)
		if p.Action != api.PolicyActionAllow || p.To == model.Firewall || !r.outside(p.To) || r.outside(p.From) || len(services) == 0 {
			continue
		}
		var names []string
		for _, s := range services {
			ports := model.PortsOf(r.c, []string{s})
			// Not services with a large range, which are about something else.
			if l := ports[api.ServiceProtocolTcp]; slices.ContainsFunc(l, func(x [2]int) bool { return x[1]-x[0] < 10 && (x[0] <= 23 && 23 <= x[1] || x[0] <= 21 && 21 <= x[1]) }) {
				names = append(names, s)
			}
		}
		if len(names) > 0 {
			r.add(found{of: p.Name, importance: medium, title: "Policy " + p.Name + " allows " + some(names) + ", which sends passwords in the clear",
				text: "Everyone on the way can read along. Use SSH or SFTP, and take it out of the policy.", path: r.where(p.Name, "services")})
		}
	}
	return len(r.internet) > 0
}

func (r *reviewer) inside() bool {
	applies := false
	for _, p := range r.policies {
		if p.Action != api.PolicyActionAllow || p.To == model.Firewall || p.From == p.To || p.SendTo != nil || r.outside(p.From) || r.outside(p.To) {
			continue
		}
		applies = true
		if !limited(p) && len(model.List(p.Destinations))+len(model.List(p.Services))+len(model.List(p.Apps))+len(model.List(p.Tags)) == 0 {
			r.add(found{of: p.Name, importance: low, title: "Zone " + p.From + " reaches everything in zone " + p.To,
				text: "Policy " + p.Name + " has no limits, so a device with malware in one zone attacks the other one too. Name the servers and services that are needed.", path: r.where(p.Name)})
		}
	}
	return applies
}

func (r *reviewer) ipsOn() bool { return r.c.Ips != nil && model.Bool(r.c.Ips.Enabled) }

// inspected says how intrusion prevention looks at the traffic of p.
func (r *reviewer) inspected(p api.Policy) bool {
	if !r.ipsOn() {
		return false
	}
	if p.Ips != nil && *p.Ips != "" {
		return *p.Ips != api.IpsModeOff
	}
	to := model.ServersZone(r.c, p)
	for _, s := range model.List(r.c.Standards) {
		if !model.Bool(s.Disabled) && s.Ips != nil && (model.Str(s.From) == "" || *s.From == p.From) && s.To == to {
			return *s.Ips != api.IpsModeOff
		}
	}
	return false
}

func (r *reviewer) incoming() bool {
	applies := false
	for _, p := range r.incomingPolicies() {
		if s := p.SendTo; s != nil && model.Str(s.Pool) != "" {
			mode := model.PublishMode(*s)
			if mode != api.PublishedServiceModeHttps && mode != api.PublishedServiceModeHttp {
				continue // the firewall cannot look into it
			}
			applies = true
			if p.WebFirewall == nil || p.WebFirewall.Mode == nil || *p.WebFirewall.Mode == "" {
				r.add(found{of: p.Name, importance: medium, title: "Nobody looks for attacks on the website of policy " + p.Name,
					text: "The web application firewall can check each request. Let it only detect first, look at what it finds, and then block.", path: r.where(p.Name, "webFirewall"),
					fix: "Detect attacks", do: r.change(p.Name, func(p *api.Policy) {
						if p.WebFirewall == nil {
							p.WebFirewall = &api.PolicyWebFirewall{}
						}
						p.WebFirewall.Mode = model.Ptr(api.WebFirewallModeDetect)
					})})
			}
			continue
		}
		applies = true
		if !r.inspected(p) {
			f := found{of: p.Name, importance: medium, title: "Nobody looks for attacks in what policy " + p.Name + " lets in", path: r.where(p.Name, "ips")}
			if r.ipsOn() {
				f.text = "Intrusion prevention is on, but not for this policy."
				f.fix, f.do = "Detect and block attacks", r.change(p.Name, func(p *api.Policy) { p.Ips = model.Ptr(api.IpsModeBlock) })
			} else {
				f.text = "Turn on intrusion prevention, and inspect this policy first. The firewall should have 4 GB of memory for it."
				f.path = []string{"ips"}
			}
			r.add(f)
		}
	}
	return applies
}

func (r *reviewer) change(name string, f func(p *api.Policy)) func(c *model.Config) {
	if strings.Contains(name, ".") {
		return nil
	}
	return func(c *model.Config) {
		if p := policy(c, name); p != nil {
			f(p)
		}
	}
}

func (r *reviewer) outgoing() bool {
	var all, without []string
	for _, p := range r.policies {
		if p.Action == api.PolicyActionAllow && p.To != model.Firewall && r.outside(p.To) && !r.outside(p.From) {
			all = append(all, p.Name)
			if !r.inspected(p) {
				without = append(without, p.Name)
			}
		}
	}
	if len(without) > 0 {
		f := found{importance: medium, title: "Not all traffic to the internet is checked for attacks", text: "Intrusion prevention does not look at " + some(without) + ". It finds malware that calls home and attacks on programs of your devices.", path: []string{"ips"}}
		if !r.ipsOn() {
			f.title, f.text = "Intrusion prevention is off", "It finds malware that calls home and attacks on programs of your devices. The firewall should have 4 GB of memory for it. Start with only detecting, which blocks nothing."
		}
		r.add(f)
	}
	return len(all) > 0
}

func (r *reviewer) threats() bool {
	if t := r.c.ThreatBlocking; t == nil || !model.Bool(t.Enabled) || len(model.List(t.Lists)) == 0 {
		r.add(found{importance: medium, title: "Known dangerous addresses are not blocked", text: "Free lists name the addresses that attack others or control malware. Threat blocking drops them before any policy, and costs next to nothing.", path: []string{"threatBlocking"}})
	}
	return len(r.internet) > 0
}

func (r *reviewer) attackers() bool {
	asks := false // whether the internet gets to something that asks for a password
	for _, z := range r.internet {
		_, web := r.reaches(z, api.ServiceProtocolTcp, model.WebPort(r.c), api.ZoneAccessHttps)
		_, ssh := r.reaches(z, api.ServiceProtocolTcp, 22, api.ZoneAccessSsh)
		b := r.c.Bastion
		asks = asks || web || ssh || b != nil && model.Bool(b.Enabled) && slices.Contains(model.List(b.From), z)
	}
	if b, on := model.BlockAttackers(r.c); asks && (!on || !model.Blocks(b, api.BlockAttackersReasonsSignIn) || !slices.ContainsFunc(r.internet, func(z string) bool { return slices.Contains(model.List(b.Zones), z) })) {
		r.add(found{importance: medium, title: "Who tries passwords from the internet can go on", text: "A sign-in is open to the internet. Block a sender for a while after repeated failed sign-ins.", path: []string{"blockAttackers"}, fix: "Block them for an hour",
			do: func(c *model.Config) {
				b := api.BlockAttackers{}
				if c.BlockAttackers != nil {
					b = *c.BlockAttackers
				}
				b.Enabled = model.Ptr(true)
				zones := slices.Clone(model.List(b.Zones))
				for _, z := range model.InternetZones(*c) {
					if !slices.Contains(zones, z) {
						zones = append(zones, z)
					}
				}
				b.Zones = &zones
				if l := model.List(b.Reasons); len(l) > 0 && !slices.Contains(l, api.BlockAttackersReasonsSignIn) {
					l = append(slices.Clone(l), api.BlockAttackersReasonsSignIn)
					b.Reasons = &l
				}
				c.BlockAttackers = &b
			}})
	}
	return asks
}

func (r *reviewer) dnsFilter() bool {
	if !model.DnsFiltering(r.c) {
		r.add(found{importance: low, title: "Names of malware and phishing sites are not filtered", text: "DNS filtering stops a device before it reaches such a site, also after a click on a wrong link.", path: []string{"dnsFilter"}})
	}
	return slices.ContainsFunc(r.c.Zones, func(z api.Zone) bool {
		return !r.outside(z.Name) && slices.Contains(model.List(z.Access), api.ZoneAccessDns)
	})
}

func (r *reviewer) plainDNS() bool {
	if len(model.List(r.c.Dns.EncryptedForwarders)) == 0 {
		r.add(found{importance: low, title: "Your provider can see and change which names you look up", text: "Choose encrypted servers for the DNS service of the firewall.", path: []string{"dns", "encryptedForwarders"}})
	}
	return true
}

func snmp(c model.Config) *api.Snmp {
	if c.Telemetry == nil || c.Telemetry.Snmp == nil || !model.Bool(c.Telemetry.Snmp.Enabled) {
		return nil
	}
	return c.Telemetry.Snmp
}

// hostDevices names everybody who has a device of the firewall. Each is a way around part
// of what separates them from it.
func (r *reviewer) hostDevices() bool {
	users := model.DeviceUsers(r.c)
	for _, d := range model.HostDevices(r.c) {
		for _, u := range users[d.Name] {
			if u.Off {
				continue
			}
			name, _, _ := strings.Cut(u.Name, "/")
			list := "containers"
			if u.Machine {
				list = "virtualMachines"
			}
			r.add(found{of: safe(d.Name) + "." + safe(u.Name), importance: low, title: u.Name + " has direct access to the device " + d.Name,
				text: "A fault in the driver of the device could let it out of its isolation. Accept this if you trust the software and it needs the device.", path: []string{list, name, "hostDevices"}})
		}
	}
	return len(model.Containers(r.c)) > 0 || len(model.Machines(r.c)) > 0
}

// virtualFunctions names every container whose traffic the firewall does not see. That can
// be what somebody wants, so it is only there to be known.
func (r *reviewer) virtualFunctions() bool {
	for _, x := range model.Containers(r.c) {
		if model.Bool(x.Disabled) {
			continue
		}
		for _, f := range model.List(x.VirtualFunctions) {
			r.add(found{of: safe(x.Name) + "." + safe(f.Name), importance: low, title: fmt.Sprintf("%s bypasses the firewall at %s", x.Name, f.Interface),
				text: "Policies, inspection and logs do not see the traffic of its adapter " + f.Name + ". Accept this if that is what you want.", path: []string{"containers", x.Name, "virtualFunctions"}})
		}
	}
	return len(model.Containers(r.c)) > 0
}

func (r *reviewer) snmp() bool {
	s := snmp(r.c)
	if s != nil && model.Str(s.Community) != "" {
		r.add(found{importance: low, title: "SNMP sends its password in the clear", text: "Version 2c has no encryption. Use a user of version 3 if your monitoring program can.", path: []string{"telemetry", "snmp", "community"}})
	}
	return s != nil
}

// machines reports those that may use any address in their network.
func (r *reviewer) machines() bool {
	l := model.Machines(r.c)
	for _, x := range l {
		if model.Bool(x.OtherAddresses) && !model.Bool(x.Disabled) {
			r.add(found{of: x.Name, importance: medium, title: "Virtual machine " + x.Name + " may use any address in its network",
				text: "A router or a cluster needs that. Any other machine could take the traffic of a device next to it, so turn it off there.", path: []string{"virtualMachines", x.Name, "otherAddresses"},
				fix: "Let " + x.Name + " only use its own address", do: func(c *model.Config) {
					for i, y := range model.List(c.VirtualMachines) {
						if y.Name == x.Name {
							(*c.VirtualMachines)[i].OtherAddresses = nil
						}
					}
				}})
		}
	}
	return len(l) > 0
}

// encryption reports what is in the list of weak encryption, as far as no other
// check does.
func (r *reviewer) encryption() bool {
	for _, w := range model.WeakEncryption(r.c) {
		if w.Check == "" {
			r.add(found{of: safe(w.ID()), importance: w.Importance, title: w.Title(), text: w.Better, path: w.Path})
		}
	}
	for _, c := range model.List(r.c.Certificates) {
		if why := model.WeakCertificate(model.Str(c.Chain)); why != "" {
			r.add(found{of: "certificates.chain." + safe(c.Name), importance: medium, title: "Certificate " + c.Name + " is weak: " + why,
				text: "Browsers refuse it, and it can be forged. Replace it with one that has an RSA key of at least 2048 bits or an elliptic curve, signed with SHA-256.", path: []string{"certificates", c.Name, "chain"}})
		}
	}
	return true
}

func (r *reviewer) bgp() bool {
	if r.c.Routing == nil || r.c.Routing.Bgp == nil {
		return false
	}
	applies := false
	for _, n := range model.List(r.c.Routing.Bgp.Neighbors) {
		a, err := netip.ParseAddr(n.Address)
		if err != nil || model.Bool(n.Disabled) || !r.outside(model.ZoneOf(r.c, a)) {
			continue
		}
		applies = true
		if model.Str(n.Password) == "" {
			r.add(found{of: safe(strings.ReplaceAll(n.Address, ":", "-")), importance: medium, title: "The router " + n.Address + " needs no password for BGP", text: "Somebody who can fake its address could send your traffic elsewhere. Agree on a password with its owner.", path: []string{"routing", "bgp", "neighbors", n.Address, "password"}})
		}
	}
	return applies
}

func (r *reviewer) updates() bool {
	if u := r.c.Updates; u != nil && model.Bool(u.Disabled) {
		r.add(found{of: "off", importance: high, title: "The firewall does not look for updates", text: "You will not hear of a version that closes a hole. Looking changes nothing by itself.", path: []string{"updates", "disabled"}, fix: "Look every day",
			do: func(c *model.Config) {
				if c.Updates != nil {
					c.Updates.Disabled = nil
				}
			}})
	} else if v := r.facts.SecurityUpdate; v != "" {
		r.add(found{of: safe(v), importance: high, title: "Version " + v + " fixes security problems", text: "Install it on the page Updates.", path: []string{"updates"}})
	}
	return true
}

func (r *reviewer) alerts() bool {
	if !slices.ContainsFunc(model.List(r.c.Alerts), func(a api.AlertTarget) bool { return !model.Bool(a.Disabled) }) {
		r.add(found{importance: medium, title: "Nobody hears of it when something is wrong", text: "The firewall can send a message to your phone or by email, such as for an attack, a broken drive or a new version.", path: []string{"alerts"}})
	}
	return true
}

func (r *reviewer) backups() bool {
	if !slices.ContainsFunc(model.List(r.c.Backups), func(b api.BackupPlace) bool { return !model.Bool(b.Disabled) }) {
		r.add(found{importance: medium, title: "The configuration is only on this firewall", text: "If its drive breaks, everything has to be set up again. Send a copy to a NAS or a storage service after each change.", path: []string{"backups"}})
	}
	return true
}

func (r *reviewer) logged() bool {
	all := r.incomingPolicies()
	var without, mine []string
	for _, p := range all {
		if !model.Bool(p.Log) {
			without = append(without, p.Name)
			if !strings.Contains(p.Name, ".") {
				mine = append(mine, p.Name)
			}
		}
	}
	if len(without) > 0 {
		f := found{importance: low, title: "Connections from the internet leave no trace", text: "The log would show who came in through " + some(without) + ", which you want to know after an attack.", path: r.where(without[0], "log")}
		if len(mine) == len(without) {
			f.fix, f.do = "Log them", func(c *model.Config) {
				for _, n := range mine {
					if p := policy(c, n); p != nil {
						p.Log = model.Ptr(true)
					}
				}
			}
		}
		r.add(f)
	}
	return len(all) > 0
}

func (r *reviewer) logElsewhere() bool {
	t := r.c.Telemetry
	if t == nil || !slices.ContainsFunc(model.List(t.LogServers), func(s api.LogServer) bool { return !model.Bool(s.Disabled) }) && (t.OpenTelemetry == nil || !model.Bool(t.OpenTelemetry.Enabled) || len(model.List(t.OpenTelemetry.Logs)) == 0) {
		r.add(found{importance: low, title: "The log is only on this firewall", text: "Who breaks in deletes traces first. A log server elsewhere keeps them, and has room for a longer time.", path: []string{"telemetry", "logServers"}})
	}
	return true
}
