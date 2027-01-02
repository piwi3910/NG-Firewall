package model

import (
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	// VisitorPort is where the firewall answers visitors who have to sign in.
	// The proxy sends them there.
	VisitorPort = 28015
	// VisitorPath starts the paths of the sign-in page. The servers behind the
	// proxy never get them.
	VisitorPath = "/.ngfw/"
)

// AsksVisitors says whether visitors of s sign in first.
func AsksVisitors(s api.PublishedService) bool {
	return s.Mode == api.PublishedServiceModeHttps && s.SignIn != nil && Bool(s.SignIn.Enabled)
}

// ForVisitors lists the published services that visitors sign in for.
func ForVisitors(c Config) []api.PublishedService {
	return slices.DeleteFunc(Published(c), func(s api.PublishedService) bool { return !AsksVisitors(s) })
}

// Answers says whether s answers to a host name.
func Answers(s api.PublishedService, host string) bool {
	hosts := List(s.HostNames)
	return len(hosts) == 0 || slices.ContainsFunc(hosts, func(h string) bool {
		if parent, ok := strings.CutPrefix(h, "*"); ok {
			return len(host) > len(parent) && strings.EqualFold(host[len(host)-len(parent):], parent)
		}
		return strings.EqualFold(h, host)
	})
}

func (v *checker) visitors() {
	host := Str(v.c.SignIn.VisitorHost)
	if host != "" && (!publicName(host) || strings.HasPrefix(host, "*")) {
		v.add(at("signIn", "visitorHost"), "%q is not a host name, such as login.example.com", host)
		return
	}
	reached, asked := false, false
	_, runs := Portal(v.c)
	for _, s := range Items(v.c.PublishedServices) {
		if s.SignIn == nil {
			continue
		}
		p := func(f string) []string { return at("publishedServices", s.Name, "signIn", f) }
		for _, x := range List(s.SignIn.OpenPaths) {
			if !pathRE.MatchString(x) || strings.Trim(x, "/") == "" {
				v.add(p("openPaths"), "%q is not a path, such as /api/webhook", x)
			}
		}
		if !Bool(s.SignIn.Enabled) {
			continue
		}
		if s.Mode != api.PublishedServiceModeHttps {
			v.add(p("enabled"), "Use the mode https with a certificate. Without encryption others could read passwords")
			continue
		}
		if Bool(s.Disabled) || host == "" || runs && OnPortal(s) {
			continue
		}
		asked = true
		if len(List(s.HostNames)) == 0 {
			v.add(at("publishedServices", s.Name, "hostNames"), "Enter the names of these servers. Visitors come back to them from %s", host)
		}
		for _, x := range Items(v.c.Certificates) {
			if slices.Contains(ServiceCertificates(s), x.Name) && s.Port == 443 && slices.ContainsFunc(x.Domains, func(d string) bool { return covers(d, host) }) {
				reached = true
			}
		}
	}
	if asked && !reached {
		v.add(at("signIn", "visitorHost"), "No policy with sign-in on port 443 has a certificate for %s. Add the name to one of those certificates", host)
	}
}
