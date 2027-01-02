package model

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// What a reverse proxy does with the requests to a website, besides passing
// them on. A published service only names its reverse proxy, and WebsiteOf finds
// the settings.

// WebsiteOf returns the reverse proxy behind a published service, or one without
// settings when a policy says all by itself.
func WebsiteOf(c Config, s api.PublishedService) api.ReverseProxy {
	if n := Str(s.ReverseProxy); n != "" {
		for _, r := range List(c.ReverseProxies) {
			if r.Name == n {
				return r
			}
		}
	}
	return api.ReverseProxy{}
}

// RoutesOf lists the routes of a published service that are not turned off.
func RoutesOf(c Config, s api.PublishedService) []api.ProxyRoute {
	if s.Mode != "https" && s.Mode != "http" {
		return nil
	}
	return slices.DeleteFunc(Items(WebsiteOf(c, s).Routes), func(r api.ProxyRoute) bool { return Bool(r.Disabled) })
}

// Proxies says whether requests of a route go to servers.
func Proxies(r api.ProxyRoute) bool {
	return r.Action == nil || *r.Action == "" || *r.Action == api.ProxyRouteActionProxy
}

// WebsiteSources lists the address objects that reverse proxies in use refer to.
func WebsiteSources(c Config) []string {
	var out []string
	for _, s := range Published(c) {
		if a := WebsiteOf(c, s).VisitorAddress; a != nil {
			out = append(out, List(a.Trusted)...)
		}
		for _, r := range RoutesOf(c, s) {
			out = append(out, List(r.Sources)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// WithPool gives a published service the servers of a pool.
func WithPool(s api.PublishedService, pool api.ServerPool) api.PublishedService {
	s.Servers, s.Sticky, s.HealthPath, s.HealthSeconds = pool.Servers, pool.Sticky, pool.HealthPath, pool.HealthSeconds
	s.ServerTls, s.Balance = nil, nil
	if pool.ServerTls != nil {
		s.ServerTls = ptr(api.PublishedServiceServerTls(*pool.ServerTls))
	}
	if pool.Balance != nil {
		s.Balance = ptr(api.PublishedServiceBalance(*pool.Balance))
	}
	return s
}

// PoolNamed finds a pool of servers.
func PoolNamed(c Config, name string) (api.ServerPool, bool) {
	for _, p := range List(c.ServerPools) {
		if p.Name == name {
			return p, true
		}
	}
	return api.ServerPool{}, false
}

// fitting chooses the certificates for hosts among all of c: for each name one
// that has it itself, or else one with a *. Names that no certificate has are in
// missing.
func fitting(c Config, hosts []string) (names, missing []string) {
	all := List(c.Certificates)
	has := make([][]string, len(all))
	for i, x := range all {
		has[i] = CertificateNames(x)
	}
	for _, h := range hosts {
		i := slices.IndexFunc(has, func(ds []string) bool {
			return slices.ContainsFunc(ds, func(d string) bool { return strings.EqualFold(d, h) })
		})
		if i < 0 {
			i = slices.IndexFunc(has, func(ds []string) bool { return slices.ContainsFunc(ds, func(d string) bool { return covers(d, h) }) })
		}
		if i < 0 {
			missing = append(missing, h)
		} else if !slices.Contains(names, all[i].Name) {
			names = append(names, all[i].Name)
		}
	}
	return names, missing
}

// withCertificates fills in the certificates of an https service that names none.
func withCertificates(c Config, s api.PublishedService) api.PublishedService {
	if s.Mode != "https" || Str(s.Certificate) != "" {
		return s
	}
	names := List(s.Certificates)
	if len(names) == 0 {
		names, _ = fitting(c, List(s.HostNames))
	}
	if len(names) > 0 {
		s.Certificate, s.Certificates = ptr(names[0]), nil
		if len(names) > 1 {
			s.Certificates = ptr(slices.Clone(names[1:]))
		}
	}
	return s
}

// ServiceCertificates lists the names of all certificates that s shows.
func ServiceCertificates(s api.PublishedService) []string {
	var out []string
	if n := Str(s.Certificate); n != "" {
		out = append(out, n)
	}
	for _, n := range List(s.Certificates) {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// ClientAuthorities returns the certificates of the authorities that sign those
// of visitors, as PEM.
func ClientAuthorities(c Config, t *api.ProxyTls) string {
	if t == nil || t.ClientCertificates == nil || *t.ClientCertificates == "" {
		return ""
	}
	var ders [][]byte
	for _, n := range List(t.ClientAuthorities) {
		if a, ok := AuthorityNamed(c, n); ok {
			if p, err := Authority(a); err == nil {
				ders = append(ders, p.Certificate[0])
			}
		}
	}
	for _, b := range blocks(Str(t.ClientAuthorityCertificates)) {
		if strings.HasSuffix(b.Type, "CERTIFICATE") && b.Bytes != nil {
			ders = append(ders, b.Bytes)
		}
	}
	return certPEM(ders...)
}

// HTTP3 says whether the websites of l are also offered over QUIC.
func (l Listener) HTTP3(c Config) bool {
	return slices.ContainsFunc(l.Services, func(s api.PublishedService) bool { return s.Mode == "https" && Bool(WebsiteOf(c, s).Http3) })
}

// Mode is how the listener treats connections. Those that it only passes on by
// their name do not count, unless there is nothing else.
func (l Listener) Mode() api.PublishedServiceMode {
	if len(l.Services) == 0 {
		return "http" // only redirects
	}
	for _, s := range l.Services {
		if s.Mode != "tls-passthrough" {
			return s.Mode
		}
	}
	return "tls-passthrough"
}

// With lists the services of l that have a mode.
func (l Listener) With(mode api.PublishedServiceMode) []api.PublishedService {
	return slices.DeleteFunc(slices.Clone(l.Services), func(s api.PublishedService) bool { return s.Mode != mode })
}

var (
	// badEscape finds a % that servers cannot read.
	badEscape     = regexp.MustCompile(`%(?:[^0-9a-fA-F]|.[^0-9a-fA-F]|.?$)`)
	proxyHeaderRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	methodRE      = regexp.MustCompile(`^[A-Z]{1,20}$`)
	paramRE       = regexp.MustCompile(`^[A-Za-z0-9._~\[\]-]{1,100}$`)
	mimeRE        = regexp.MustCompile(`^[a-z]+/[a-z0-9.+-]+(; ?charset=[A-Za-z0-9-]+)?$`)
	holderRE      = regexp.MustCompile(`\{[a-z]+\}`)
)

// HeaderHolders and LocationHolders are what can stand for a part of the request
// in a header and in the address of a redirect.
var (
	HeaderHolders   = []string{"{client}", "{host}", "{path}", "{uri}", "{scheme}", "{certificate}"}
	LocationHolders = []string{"{host}", "{path}", "{query}", "{uri}"}
)

// ownHeaders belong to the connection, or the firewall sets them itself.
var ownHeaders = []string{"host", "connection", "content-length", "transfer-encoding", "upgrade", "te", "trailer", "keep-alive", "proxy-connection",
	"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-port", "x-forwarded-proto", "x-forwarded-user", "x-real-ip"}

// CertificateFits says whether x is good for a host name.
func CertificateFits(x api.Certificate, host string) bool {
	return slices.ContainsFunc(CertificateNames(x), func(d string) bool { return covers(d, host) })
}

func unprintable(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

// holders refuses names in braces that stand for nothing.
func (v *checker) holders(s string, known []string, path []string) {
	for _, h := range holderRE.FindAllString(s, -1) {
		if !slices.Contains(known, h) {
			v.add(path, "%s stands for nothing. Use %s", h, strings.Join(known, ", "))
		}
	}
}

// website checks what a reverse proxy has besides the settings that policies can
// have too.
func (v *checker) website(c Config, r api.ReverseProxy, pools map[string]api.ServerPool) {
	p := func(f ...string) []string { return append(at("reverseProxies", r.Name), f...) }
	mode := api.ReverseProxyModeHttps
	if r.Mode != nil && *r.Mode != "" {
		mode = *r.Mode
	}
	certs := byName(List(c.Certificates), func(x api.Certificate) string { return x.Name })
	objects := byName(c.Addresses, func(a api.Address) string { return a.Name })
	refs(v, certs, "certificate", List(r.Certificates), p("certificates"))

	// Each of these would be ignored without a word.
	t := api.ProxyTls{}
	if r.Tls != nil {
		t = *r.Tls
	}
	reads := map[string]bool{
		"routes": len(List(r.Routes)) > 0, "hostHeader": Str(r.HostHeader) != "", "requestHeaders": len(List(r.RequestHeaders)) > 0,
		"responseHeaders": len(List(r.ResponseHeaders)) > 0, "securityHeaders": Bool(r.SecurityHeaders), "compression": Bool(r.Compression),
		"cacheMegabytes": Int(r.CacheMegabytes) > 0, "limits": r.Limits != nil && *r.Limits != (api.ProxyLimits{}), "accounts": len(List(r.Accounts)) > 0, "path": Str(r.Path) != "",
		"visitorAddress": r.VisitorAddress != nil && r.VisitorAddress.From != nil && *r.VisitorAddress.From != "",
	}
	decrypts := map[string]bool{
		"certificates": len(List(r.Certificates)) > 0, "http3": Bool(r.Http3),
		"tls": t.Minimum != nil && *t.Minimum != "" || t.ClientCertificates != nil && *t.ClientCertificates != "" || Int(t.HstsDays) > 0,
	}
	if mode == api.ReverseProxyModeTlsPassthrough {
		for f, set := range reads {
			if set {
				v.add(p(f), "With tls-passthrough only the servers can read the requests. Use https for this")
			}
		}
	}
	if mode != api.ReverseProxyModeHttps {
		for f, set := range decrypts {
			if set {
				v.add(p(f), "Only with https does the firewall handle the encryption")
			}
		}
	}

	if t.Minimum != nil && *t.Minimum != "" && !t.Minimum.Valid() {
		v.add(p("tls", "minimum"), "%q is not a version to choose", *t.Minimum)
	}
	asks := t.ClientCertificates != nil && *t.ClientCertificates != ""
	if asks && !t.ClientCertificates.Valid() {
		v.add(p("tls", "clientCertificates"), "%q is not a choice", *t.ClientCertificates)
	}
	signers := byName(List(c.Authorities), func(a api.CertificateAuthority) string { return a.Name })
	for _, n := range List(t.ClientAuthorities) {
		ref(v, signers, "authority", n, p("tls", "clientAuthorities"))
		if a, ok := signers[n]; ok && a.Type != "own" {
			v.add(p("tls", "clientAuthorities"), "%s signs certificates of websites for everybody. Choose an own authority", n)
		}
	}
	if x := Str(t.ClientAuthorityCertificates); x != "" {
		found := blocks(x)
		bad := len(found) == 0
		for _, b := range found {
			if _, err := Certificate(certPEM(b.Bytes)); err != nil || !strings.HasSuffix(b.Type, "CERTIFICATE") {
				bad = true
			}
		}
		if bad {
			v.add(p("tls", "clientAuthorityCertificates"), "Enter certificates as text that starts with -----BEGIN CERTIFICATE-----, without a key")
		}
	}
	if asks && len(List(t.ClientAuthorities)) == 0 && Str(t.ClientAuthorityCertificates) == "" {
		v.add(p("tls", "clientAuthorities"), "Choose who signs the certificates of visitors")
	}
	if asks && len(List(r.HostNames)) == 0 {
		v.add(p("hostNames"), "Enter the host names. The firewall asks for a certificate before it sees anything else of a request")
	}
	if Int(t.HstsDays) == 0 && (Bool(t.HstsSubdomains) || Bool(t.HstsPreload)) {
		v.add(p("tls", "hstsDays"), "Enter for how many days browsers only use https")
	} else if Bool(t.HstsPreload) && (Int(t.HstsDays) < 365 || !Bool(t.HstsSubdomains)) {
		v.add(p("tls", "hstsPreload"), "The list of browsers takes names with at least 365 days and all names below")
	}

	v.seenHost(Str(r.HostHeader), p("hostHeader"))
	v.proxyHeaders(List(r.RequestHeaders), func(f ...string) []string { return p(append([]string{"requestHeaders"}, f...)...) })
	v.proxyHeaders(List(r.ResponseHeaders), func(f ...string) []string { return p(append([]string{"responseHeaders"}, f...)...) })
	v.proxyLimits(r.Limits, func(f string) []string { return p("limits", f) })
	if n := r.CacheMegabytes; n != nil && (*n < 1 || *n > 1024) {
		v.add(p("cacheMegabytes"), "Use between 1 and 1024 MB")
	}
	if n := r.CacheSeconds; n != nil && (*n < 1 || *n > 86400) {
		v.add(p("cacheSeconds"), "Keep answers between 1 and 86400 seconds")
	}
	if Int(r.CacheMegabytes) > 0 && len(List(r.Accounts)) > 0 {
		v.add(p("cacheMegabytes"), "A cache gives everybody the same answers, so it does not go together with accounts")
	} else if Int(r.CacheMegabytes) > 0 && asks {
		v.add(p("cacheMegabytes"), "A cache gives everybody the same answers, so it does not go together with certificates of visitors")
	}
	if a := r.VisitorAddress; a != nil {
		from := a.From != nil && *a.From != ""
		if from && !a.From.Valid() {
			v.add(p("visitorAddress", "from"), "%q is not a choice", *a.From)
		}
		refs(v, objects, "address object", List(a.Trusted), p("visitorAddress", "trusted"))
		if from && len(List(a.Trusted)) == 0 {
			v.add(p("visitorAddress", "trusted"), "Choose the addresses of the proxies. Otherwise everybody could claim any address")
		} else if !from && len(List(a.Trusted)) > 0 {
			v.add(p("visitorAddress", "from"), "Choose where the address of the visitor is")
		}
	}
	known := map[string]bool{}
	for _, a := range List(r.Accounts) {
		if known[a.Name] {
			v.add(p("accounts", a.Name, "name"), "%q is used twice", a.Name)
		}
		known[a.Name] = true
		switch {
		case !nameRE.MatchString(a.Name):
			v.add(p("accounts", a.Name, "name"), "%q is not a valid name. %s", a.Name, nameRule)
		case a.Password == "":
			v.add(p("accounts", a.Name, "password"), "Enter a password")
		case unprintable(a.Password) || len(a.Password) > 200:
			v.add(p("accounts", a.Name, "password"), "A password cannot have line breaks or more than 200 characters")
		}
	}
	seen := map[string]bool{}
	for _, x := range List(r.Routes) {
		q := func(f ...string) []string { return p(append([]string{"routes", x.Name}, f...)...) }
		if !nameRE.MatchString(x.Name) {
			v.add(q("name"), "%q is not a valid name. %s", x.Name, nameRule)
		}
		if seen[x.Name] {
			v.add(q("name"), "%q is used twice", x.Name)
		}
		seen[x.Name] = true
		v.proxyRoute(r, x, pools, objects, q)
	}
}

func (v *checker) proxyRoute(r api.ReverseProxy, x api.ProxyRoute, pools map[string]api.ServerPool, objects map[string]api.Address, p func(...string) []string) {
	hosts := List(r.HostNames)
	for _, h := range List(x.HostNames) {
		if !publicName(h) {
			v.add(p("hostNames"), "%q is not a host name", h)
		} else if len(hosts) > 0 && !slices.ContainsFunc(hosts, func(o string) bool { return covers(o, h) }) {
			v.add(p("hostNames"), "%q is not a host name of the reverse proxy", h)
		}
	}
	match := api.ProxyRouteMatchPrefix
	if x.Match != nil && *x.Match != "" {
		match = *x.Match
	}
	path := Str(x.Path)
	switch {
	case !match.Valid():
		v.add(p("match"), "%q is not a choice", match)
	case path == "" && match != api.ProxyRouteMatchPrefix:
		v.add(p("path"), "Enter what the path is compared with")
	case match == api.ProxyRouteMatchRegex:
		if _, err := regexp.Compile(path); err != nil || unprintable(path) || len(path) > 500 {
			v.add(p("path"), "%q is not a regular expression, such as ^/user/([0-9]+)$", path)
		}
	case path != "" && !pathRE.MatchString(path):
		v.add(p("path"), "%q is not a path, such as /api", path)
	}
	for _, m := range List(x.Methods) {
		if !methodRE.MatchString(m) {
			v.add(p("methods"), "%q is not a method, such as GET or POST", m)
		}
	}
	matches := func(field string, l []api.ProxyMatch, name *regexp.Regexp) {
		seen := map[string]bool{}
		for _, m := range l {
			if k := strings.ToLower(m.Name); !name.MatchString(m.Name) {
				v.add(p(field, m.Name, "name"), "%q is not a name", m.Name)
			} else if seen[k] {
				v.add(p(field, m.Name, "name"), "%q is listed twice", m.Name)
			} else {
				seen[k] = true
			}
			if unprintable(Str(m.Value)) || len(Str(m.Value)) > 500 {
				v.add(p(field, m.Name, "value"), "The value cannot have line breaks or more than 500 characters")
			}
		}
	}
	matches("headers", List(x.Headers), proxyHeaderRE)
	matches("query", List(x.Query), paramRE)
	refs(v, objects, "address object", List(x.Sources), p("sources"))
	if n := x.Percent; n != nil && (*n < 1 || *n > 99) {
		v.add(p("percent"), "Use between 1 and 99, or leave it empty for all")
	}
	v.proxyLimits(x.Limits, func(f string) []string { return p("limits", f) })

	action := api.ProxyRouteActionProxy
	if !Proxies(x) {
		action = *x.Action
	}
	if !action.Valid() {
		v.add(p("action"), "%q is not a choice", action)
		return
	}
	only := func(of api.ProxyRouteAction, fields map[string]bool) {
		for f, set := range fields {
			if set && of != action {
				v.add(p(f), "Only a route with the action %s has this", of)
			}
		}
	}
	only(api.ProxyRouteActionProxy, map[string]bool{"pool": Str(x.Pool) != "", "rewrite": Str(x.Rewrite) != "", "hostHeader": Str(x.HostHeader) != ""})
	only(api.ProxyRouteActionRedirect, map[string]bool{"location": Str(x.Location) != ""})
	only(api.ProxyRouteActionRespond, map[string]bool{"text": Str(x.Text) != "", "contentType": Str(x.ContentType) != ""})
	status := x.Status
	switch action {
	case api.ProxyRouteActionProxy:
		if status != nil {
			v.add(p("status"), "The servers give the status, unless the route redirects or responds")
		}
		if n := Str(x.Pool); n != "" {
			ref(v, pools, "load balancer", n, p("pool"))
		}
		v.seenHost(Str(x.HostHeader), p("hostHeader"))
		if w := Str(x.Rewrite); w != "" {
			switch {
			case path == "":
				v.add(p("path"), "Enter the path that the rewrite replaces")
			case badEscape.MatchString(w):
				v.add(p("rewrite"), "Write a %% in a path as %%25")
			case match == api.ProxyRouteMatchRegex && (!strings.HasPrefix(w, "/") && !strings.HasPrefix(w, `\`) || unprintable(w) || strings.ContainsAny(w, " ?#") || len(w) > 500):
				v.add(p("rewrite"), `%q is not a path, such as /\1`, w)
			case match != api.ProxyRouteMatchRegex && !pathRE.MatchString(w):
				v.add(p("rewrite"), "%q is not a path, such as /", w)
			}
		}
	case api.ProxyRouteActionRedirect:
		to := Str(x.Location)
		if !strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "https://") && !strings.HasPrefix(to, "http://") || unprintable(to) || strings.ContainsAny(to, " \"<>\\") || len(to) > 1000 {
			v.add(p("location"), "Enter an address, such as https://www.example.com{uri}")
		}
		v.holders(to, LocationHolders, p("location"))
		if status != nil && !slices.Contains([]int{301, 302, 303, 307, 308}, *status) {
			v.add(p("status"), "A redirect has the status 301, 302, 303, 307 or 308")
		}
	case api.ProxyRouteActionRespond:
		if status != nil && (*status < 200 || *status > 599) {
			v.add(p("status"), "The status must be between 200 and 599")
		}
		if s := Str(x.Text); len(s) > 8000 || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && !strings.ContainsRune("\n\r\t", r) }) {
			v.add(p("text"), "The text can have up to 8000 characters")
		}
		if t := Str(x.ContentType); t != "" && !mimeRE.MatchString(t) {
			v.add(p("contentType"), "%q is not a kind of text, such as text/html", t)
		}
	}
}

func (v *checker) seenHost(s string, path []string) {
	if s != "" && !HostName(s) {
		v.add(path, "%q is not a host name", s)
	}
}

func (v *checker) proxyHeaders(l []api.ProxyHeader, p func(...string) []string) {
	seen := map[string]bool{}
	for _, h := range l {
		name := strings.ToLower(h.Name)
		switch {
		case !proxyHeaderRE.MatchString(h.Name):
			v.add(p(h.Name, "name"), "%q is not the name of a header, such as X-Tenant", h.Name)
		case seen[name]:
			v.add(p(h.Name, "name"), "%q is listed twice", h.Name)
		case slices.Contains(ownHeaders, name) || strings.HasPrefix(name, "x-ngfw-"):
			v.add(p(h.Name, "name"), "The firewall sets this header itself. For Host, use the host name that the servers see")
		}
		seen[name] = true
		if unprintable(Str(h.Value)) || len(Str(h.Value)) > 1500 {
			v.add(p(h.Name, "value"), "The value cannot have line breaks or more than 1500 characters")
		}
		v.holders(Str(h.Value), HeaderHolders, p(h.Name, "value"))
	}
}

func (v *checker) proxyLimits(l *api.ProxyLimits, p func(string) []string) {
	if l == nil {
		return
	}
	if n := l.Requests; n != nil && (*n < 1 || *n > 1000000) {
		v.add(p("requests"), "Use between 1 and 1000000 requests")
	}
	if n := l.Seconds; n != nil && (*n < 1 || *n > 86400) {
		v.add(p("seconds"), "Use between 1 and 86400 seconds")
	} else if n != nil && l.Requests == nil {
		v.add(p("requests"), "Enter how many requests a visitor may send in this time")
	}
	refs(v, fileTypesOf(v.c), "file type", List(l.BlockFileTypes), p("blockFileTypes"))
	if n := l.BodyKilobytes; n != nil && (*n < 1 || *n > 104857600) {
		v.add(p("bodyKilobytes"), "Use between 1 KB and 100 GB")
	}
}

// takesUDP says what else uses the UDP port that l would answer HTTP/3 on.
func takesUDP(c Config, l Listener) string {
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeWireguard && Int(Wireguard(i).ListenPort) == l.Port {
			return i.Name
		}
		if i.Type == api.InterfaceTypeOpenvpn && OpenvpnServes(i) && !OpenvpnTCP(Openvpn(i)) && OpenvpnListens(Openvpn(i)) == l.Port {
			return i.Name
		}
	}
	return Occupied(c, l.Zone, l.Address, "udp", l.Port)
}
