package model

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// The SSL VPN portal is made of published services: one for the portal itself, and
// one for each website on it. So it shares a port with the other websites, and the
// proxy lets nobody through who did not sign in.
const (
	// PortalPort is where the service behind the portal answers the proxy.
	PortalPort = 28019

	portalPrefix = "portal/"
	// PortalService is the name of the portal among the published services. No app
	// can have this name.
	PortalService = portalPrefix + "-"
)

// OfPortal tells whether a published service is the portal or one of its websites.
// A policy with the name portal can have parts such as portal/2.
func OfPortal(name string) bool {
	app, ok := strings.CutPrefix(name, portalPrefix)
	return ok && app != "" && (app[0] < '0' || app[0] > '9')
}

// serviceNamed names a published service in a message.
func serviceNamed(s api.PublishedService) string {
	if OfPortal(s.Name) {
		if app, ok := PortalAppOf(s.Name); ok {
			return "The app " + app + " of the SSL VPN portal"
		}
		return "The SSL VPN portal"
	}
	return "The published service " + s.Name
}

// shortName is serviceNamed without saying what a policy publishes.
func shortName(name string) string {
	if OfPortal(name) {
		return serviceNamed(api.PublishedService{Name: name})
	}
	return name
}

// Forbidden tells whether the portal never goes to an address, because the
// firewall itself has it or it is not that of a single server. Addresses that
// another network gives the firewall are not in the configuration.
func Forbidden(c Config, ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || slices.Contains(OwnAddresses(c), ip)
}

// OwnAddresses lists the addresses that the configuration gives the firewall.
func OwnAddresses(c Config) []netip.Addr {
	var out []netip.Addr
	for _, i := range c.Interfaces {
		for _, a := range List(i.Addresses) {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p.Addr().Unmap())
			}
		}
	}
	return out
}

// PortalAppOf is the name of the app that a published service belongs to.
func PortalAppOf(name string) (string, bool) {
	if !OfPortal(name) || name == PortalService {
		return "", false
	}
	return strings.TrimPrefix(name, portalPrefix), true
}

// Portal returns the settings of the portal, and whether it runs.
func Portal(c Config) (api.Portal, bool) {
	var p api.Portal
	if c.Portal != nil {
		p = *c.Portal
	}
	if p.Port == nil {
		p.Port = ptr(443)
	}
	return p, Bool(p.Enabled)
}

// PortalHost is the name of the portal, with the port if browsers need it.
func PortalHost(c Config) string {
	p, on := Portal(c)
	if !on || *p.Port == 443 {
		return strings.ToLower(Str(p.HostName))
	}
	return strings.ToLower(Str(p.HostName)) + ":" + strconv.Itoa(*p.Port)
}

// PortalApps lists the apps that are not turned off.
func PortalApps(c Config) []api.PortalApp {
	return on(List(c.PortalApps), func(a api.PortalApp) *bool { return a.Disabled })
}

// AppKind is what a portal app opens.
func AppKind(a api.PortalApp) api.PortalAppKind {
	if a.Kind == nil || *a.Kind == "" {
		return api.PortalAppKindWebsite
	}
	return *a.Kind
}

// AppPort is the port of the server of a portal app.
func AppPort(a api.PortalApp) int {
	switch {
	case a.Port != nil:
		return *a.Port
	case AppKind(a) == api.PortalAppKindVnc:
		return 5900
	case AppKind(a) == api.PortalAppKindRdp:
		return 3389
	case a.ServerTls != nil && *a.ServerTls != "" && *a.ServerTls != api.PortalAppServerTlsNone:
		return 443
	}
	return 80
}

// AppHost is the name that a website has on the portal.
func AppHost(c Config, a api.PortalApp) string {
	p, _ := Portal(c)
	return strings.ToLower(cmp.Or(Str(a.HostName), strings.ReplaceAll(a.Name, "_", "-")+"."+Str(p.HostName)))
}

// PortalSSH lists the SSH servers that are on the portal.
func PortalSSH(c Config) []api.SshServer {
	if _, runs := Portal(c); !runs {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(SSHServers(c)), func(s api.SshServer) bool { return !Bool(s.Portal) || Bool(s.Disabled) })
}

// withPortal publishes the portal and its websites. Doing it again changes nothing.
func withPortal(c Config) Config {
	p, runs := Portal(c)
	if !runs || Str(p.HostName) == "" || slices.ContainsFunc(List(c.PublishedServices), func(s api.PublishedService) bool { return s.Name == PortalService }) {
		return c
	}
	service := func(name, host string, x api.PublishedServer, tls *api.PublishedServiceServerTls, users *[]string) api.PublishedService {
		return api.PublishedService{
			Name: name, From: List(p.From), Sources: p.Sources, Port: *p.Port, Mode: api.PublishedServiceModeHttps, Certificate: p.Certificate,
			HostNames: &[]string{host}, Servers: []api.PublishedServer{x}, ServerTls: tls, Log: ptr(true),
			SignIn: &api.VisitorSignIn{Enabled: ptr(true)}, Users: users,
		}
	}
	all := slices.Clone(List(c.PublishedServices))
	all = append(all, service(PortalService, strings.ToLower(Str(p.HostName)), api.PublishedServer{Name: "portal", Address: "127.0.0.1", Port: PortalPort}, nil, nil))
	for _, a := range PortalApps(c) {
		if AppKind(a) != api.PortalAppKindWebsite {
			continue
		}
		var tls *api.PublishedServiceServerTls
		if a.ServerTls != nil {
			tls = ptr(api.PublishedServiceServerTls(*a.ServerTls))
		}
		all = append(all, service(portalPrefix+a.Name, AppHost(c, a), api.PublishedServer{Name: "server", Address: a.Address, Port: AppPort(a)}, tls, a.Users))
	}
	c.PublishedServices = &all
	return c
}

// portalEntered translates where a problem of these services is.
func portalEntered(path []string) []string {
	field := ""
	if len(path) > 2 {
		field = path[2]
	}
	app, ok := PortalAppOf(path[1])
	shared := slices.Contains([]string{"from", "sources", "port", "certificate"}, field)
	switch {
	case !ok || shared:
		return at("portal", strings.Replace(field, "hostNames", "hostName", 1))
	case field == "servers" && len(path) > 4:
		return at("portalApps", app, path[4])
	}
	return at("portalApps", app, strings.Replace(field, "hostNames", "hostName", 1))
}

// SignInAt is the name, with a port if needed, where people sign in who want to
// go to host, and whether that one sign-in counts for other names too. The portal and
// what is on it has a place of its own.
func SignInAt(c Config, host string) (at string, shared bool) {
	_, runs := Portal(c)
	name, port := host, 443
	if h, n, ok := strings.Cut(host, ":"); ok {
		name = h
		port, _ = strconv.Atoi(n)
	}
	name = strings.TrimSuffix(name, ".")
	for _, s := range ForVisitors(c) {
		if runs && s.Port == port && OnPortal(s) && Answers(s, name) {
			return PortalHost(c), true
		}
	}
	if v := Str(c.SignIn.VisitorHost); v != "" {
		return strings.ToLower(v), true
	}
	return host, false
}

// OnPortal says whether people find a published service on the portal.
func OnPortal(s api.PublishedService) bool {
	return OfPortal(s.Name) || AsksVisitors(s) && Bool(s.SignIn.Portal)
}

// MayUse tells whether somebody has a kind of remote access. groups are those that an
// outside service told. It says nothing about what they reach with it.
func MayUse(c Config, user string, groups []string, a api.Access) bool {
	u, known := User(c, user)
	if known && Off(u) {
		return false
	}
	all := slices.Clone(List(u.Access))
	groups = slices.Concat(groups, GroupsOf(c, user))
	for _, g := range c.Groups {
		if slices.Contains(groups, g.Name) {
			all = append(all, List(g.Access)...)
		}
	}
	return len(all) == 0 || slices.Contains(all, a)
}

// LacksSecondFactor tells whether the portal wants a second factor that a user
// does not have. provider is the outside service that saw the user, if any. One
// that has a sign-in page of its own asks for it there.
func LacksSecondFactor(c Config, user, provider string) bool {
	if p, _ := Portal(c); Bool(p.WithoutTwoFactor) {
		return false
	}
	if provider != "" && !slices.ContainsFunc(Providers(c), func(p api.Provider) bool { return p.Name == provider && Directory(p) }) {
		return false
	}
	u, _ := User(c, user)
	return Str(u.TwoFactor) == ""
}

// EntersPortal tells whether somebody may use a published service of the portal, or
// for PortalService whether anything there is for them.
func EntersPortal(c Config, s api.PublishedService, user string, groups []string) bool {
	if !MayUse(c, user, groups, api.AccessPortal) {
		return false
	}
	if s.Name != PortalService {
		return IsAnyOf(c, List(s.Users), user, groups)
	}
	for _, a := range PortalApps(c) {
		if IsAnyOf(c, List(a.Users), user, groups) {
			return true
		}
	}
	for _, x := range PortalSSH(c) {
		if IsAnyOf(c, List(x.Users), user, groups) {
			return true
		}
	}
	for _, x := range ForVisitors(c) {
		if !OfPortal(x.Name) && OnPortal(x) && MayUse(c, user, groups, api.AccessWebsites) && (len(List(x.Users)) == 0 || IsAnyOf(c, List(x.Users), user, groups)) {
			return true
		}
	}
	return false
}

func (v *checker) kinds(list []api.Access, path []string) {
	for i, a := range list {
		if !a.Valid() {
			v.add(path, "%q is not a kind of remote access", a)
		} else if slices.Contains(list[:i], a) {
			v.add(path, "%q is listed twice", a)
		}
	}
	if len(list) > 1 && slices.Contains(list, api.AccessNone) {
		v.add(path, "None stands alone")
	}
}

func (v *checker) portal() {
	c := v.c
	for _, u := range c.Users {
		v.kinds(List(u.Access), at("users", u.Name, "access"))
	}
	for _, g := range c.Groups {
		v.kinds(List(g.Access), at("groups", g.Name, "access"))
	}
	zones := byName(c.Zones, func(z api.Zone) string { return z.Name })
	p, runs := Portal(c)
	where := func(f string) []string { return at("portal", f) }
	refs(v, zones, "zone", List(p.From), where("from"))
	host := strings.ToLower(Str(p.HostName))
	if host != "" && (!publicName(host) || strings.HasPrefix(host, "*")) {
		v.add(where("hostName"), "%q is not a host name, such as vpn.example.com", host)
	} else if runs && host == "" {
		v.add(where("hostName"), "Enter the name of the portal, such as vpn.example.com")
	}
	if len(Str(p.Title)) > 60 {
		v.add(where("title"), "Use up to 60 letters")
	}
	if runs && strings.EqualFold(host, c.System.Hostname) || host != "" && strings.HasPrefix(strings.ToLower(Str(c.SignIn.Url))+"/", "https://"+host+"/") {
		v.add(where("hostName"), "The web interface of the firewall has this name. Give the portal another one")
	}
	if b, on := Bastion(c); runs && on && *b.Port == *p.Port && slices.ContainsFunc(List(p.From), func(z string) bool { return slices.Contains(List(b.From), z) }) {
		v.add(where("port"), "The SSH bastion uses this port")
	}
	people := byName(c.Users, func(u api.User) string { return u.Name })
	for _, g := range c.Groups {
		people[g.Name] = api.User{}
	}
	keys(v, "portalApps", List(c.PortalApps), func(a api.PortalApp) string { return a.Name }, nameRE, nameRule)
	for _, a := range List(c.PortalApps) {
		q := func(f string) []string { return at("portalApps", a.Name, f) }
		refs(v, people, "user or group", List(a.Users), q("users"))
		if len(Str(a.Label)) > 60 {
			v.add(q("label"), "Use up to 60 letters")
		}
		if n := a.Port; n != nil && (*n < 1 || *n > 65535) {
			v.add(q("port"), "The port must be between 1 and 65535")
		}
		v.portalAddress(a.Address, q("address"))
		if AppKind(a) != api.PortalAppKindRdp {
			for f, set := range map[string]bool{"files": Bool(a.Files), "withoutNla": Bool(a.WithoutNla)} {
				if set {
					v.add(q(f), "Only a screen with RDP has this")
				}
			}
		}
		switch AppKind(a) {
		case api.PortalAppKindWebsite:
			if t := a.ServerTls; t != nil && *t != "" && !t.Valid() {
				v.add(q("serverTls"), "%q is not a choice", *t)
			}
			if h := Str(a.HostName); h != "" && (!publicName(h) || strings.HasPrefix(h, "*")) {
				v.add(q("hostName"), "%q is not a host name, such as nas.vpn.example.com", h)
			}
			if x := Str(a.Path); x != "" && !healthRE.MatchString(x) {
				v.add(q("path"), "%q is not a path, such as /admin", x)
			}
		case api.PortalAppKindVnc, api.PortalAppKindRdp:
			for f, set := range map[string]bool{"hostName": Str(a.HostName) != "", "path": Str(a.Path) != "", "serverTls": a.ServerTls != nil && *a.ServerTls != ""} {
				if set {
					v.add(q(f), "Only a website has this")
				}
			}
		default:
			v.add(q("kind"), "%q is not a kind of app", *a.Kind)
		}
	}
	for _, s := range PortalSSH(c) {
		v.portalAddress(s.Address, at("sshServers", s.Name, "address"))
	}
	for _, s := range Items(c.PublishedServices) {
		if s.SignIn == nil || !Bool(s.SignIn.Portal) || OfPortal(s.Name) {
			continue
		}
		in := at("publishedServices", s.Name, "signIn", "portal")
		switch {
		case !Bool(s.SignIn.Enabled):
			v.add(in, "Ask for a sign-in first, so that the portal knows who may enter")
		case !runs || Bool(s.Disabled):
		case len(List(s.HostNames)) == 0 || strings.HasPrefix(List(s.HostNames)[0], "*"):
			v.add(in, "Enter the host name of these servers first, so that the portal can lead there")
		case slices.ContainsFunc(s.From, func(z string) bool { return !slices.Contains(List(p.From), z) }):
			v.add(in, "People sign in on the portal, so open the portal to the zone of this policy as well")
		}
	}
}

// portalAddress refuses the firewall itself, so that the portal leads to nothing
// that only listens there.
func (v *checker) portalAddress(s string, path []string) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		if !HostName(s) {
			v.add(path, "Enter the name or IP address of the server")
		} else if l := strings.ToLower(strings.TrimSuffix(s, ".")); l == "localhost" || strings.HasSuffix(l, ".localhost") || l == strings.ToLower(v.c.System.Hostname) {
			v.add(path, "This is the firewall itself, which the portal does not open")
		}
		return
	}
	switch {
	case ip.Zone() != "" || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.Is4In6():
		v.add(path, "%q is not the address of a server", s)
	case Forbidden(v.c, ip):
		v.add(path, "This is the firewall itself, which the portal does not open")
	}
}
