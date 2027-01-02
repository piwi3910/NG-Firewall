package render

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
)

// The settings of reverse proxies, see model.WebsiteOf. What decides about a
// request is in the frontend, before the web firewall looks at it. What changes
// the request for the servers is in the backend, after that, so the web firewall
// sees requests as they came.

const (
	// ProxyLists starts the names of files with the certificates of a listener.
	ProxyLists = GeneratedDir + "/haproxy-certificates-"
	// ProxyClients starts the names of files with the authorities of visitors.
	ProxyClients = GeneratedDir + "/haproxy-clients-"
)

// text quotes s for the configuration of the proxy.
func text(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(s) + `"`
}

// format quotes s where the proxy looks for its own variables in a text, and puts
// those in place of names in braces.
func format(s string, holders map[string]string) string {
	s = strings.ReplaceAll(s, "%", "%%")
	for k, v := range holders {
		s = strings.ReplaceAll(s, "{"+k+"}", "%["+v+"]")
	}
	return text(s)
}

// wildcard is a regular expression for a value where * stands for anything. It
// also keeps the proxy from taking the value for a word of its own.
func wildcard(s string) string {
	return text("^" + strings.ReplaceAll(regexp.QuoteMeta(s), `\*`, ".*") + "$")
}

// sent is a regular expression for a path as somebody may send it: some programs
// write signs such as @ with a %.
func sent(path string) string {
	var b strings.Builder
	for _, c := range []byte(path) {
		switch {
		case c == '/':
			b.WriteString("/+")
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "(?:%s|%%%02X|%%%02x)", regexp.QuoteMeta(string(c)), c, c)
		}
	}
	return b.String()
}

func isService(s api.PublishedService) string {
	return fmt.Sprintf("{ var(txn.svc) -m str %s }", s.Name)
}

// routeName is the name of a route, and of its backend if it has one.
func routeName(s api.PublishedService, r api.ProxyRoute) string {
	return BackendOf(s.Name + "::" + r.Name)
}

func isRoute(s api.PublishedService, r api.ProxyRoute) string {
	return fmt.Sprintf("{ var(txn.route) -m str %s }", routeName(s, r))
}

// ownBackend says whether the servers get requests of r in another way than others.
func ownBackend(r api.ProxyRoute) bool {
	return model.Proxies(r) && (model.Str(r.Pool) != "" || model.Str(r.Rewrite) != "" || model.Str(r.HostHeader) != "")
}

// routeBackends lists the backends of routes of these services.
func (h *proxyConf) routeBackends(services []api.PublishedService) []string {
	var out []string
	for _, s := range services {
		for _, r := range model.RoutesOf(h.c, s) {
			if ownBackend(r) {
				out = append(out, routeName(s, r))
			}
		}
	}
	return out
}

func objectFiles(names []string) string {
	var b strings.Builder
	for _, o := range names {
		b.WriteString(" -f " + ProxySources + o + ".txt")
	}
	return b.String()
}

// expectProxy reads the address of visitors that a proxy in front of the firewall
// tells before anything else.
func (h *proxyConf) expectProxy(l model.Listener) {
	var from []string
	for _, s := range l.All() {
		if a := model.WebsiteOf(h.c, s).VisitorAddress; a != nil && a.From != nil && *a.From == api.ProxyVisitorAddressFromProxyProtocol {
			for _, o := range model.List(a.Trusted) {
				if !slices.Contains(from, o) {
					from = append(from, o)
				}
			}
		}
	}
	if len(from) > 0 {
		h.line("    tcp-request connection expect-proxy layer4 if { src%s }", objectFiles(from))
	}
}

// certificates writes which certificates a listener shows, as options of bind.
func (h *proxyConf) certificates(l model.Listener, services []api.PublishedService) string {
	// A service for any name comes first, because the first certificate is for
	// clients that ask for an unknown name. Without one, such clients are refused.
	strict, special := " strict-sni", false
	var anyName, named []api.PublishedService
	var filtered []string
	for _, s := range services {
		if len(model.List(s.HostNames)) == 0 {
			strict = ""
			anyName = append(anyName, s)
		} else {
			named = append(named, s)
			for _, n := range model.List(s.HostNames) {
				filtered = append(filtered, strings.ToLower(n))
			}
		}
		if h.tlsOptions(s) != "" {
			special = true
		}
	}
	slices.Reverse(anyName)
	ordered := slices.Concat(anyName, named)
	if !special {
		var files []string
		for _, s := range ordered {
			for _, n := range model.ServiceCertificates(s) {
				if f := h.certs[n]; !slices.Contains(files, f) {
					files = append(files, f)
				}
			}
		}
		out := ""
		for _, f := range files {
			out += " crt " + f
		}
		return out + strict
	}
	// Each name has its own rules about encryption, so the list says which names
	// a line is for.
	var b strings.Builder
	slices.Sort(filtered)
	filtered = slices.Compact(filtered)
	said := map[string]bool{}
	for _, s := range ordered {
		options := h.tlsOptions(s)
		for _, n := range model.ServiceCertificates(s) {
			line := h.certs[n]
			if options != "" {
				line += " [" + options + "]"
			}
			if hosts := model.List(s.HostNames); len(hosts) > 0 {
				line += h.namesFor(n, hosts)
			} else {
				for _, x := range filtered {
					line += " !" + x
				}
			}
			if !said[line] {
				fmt.Fprintln(&b, line)
			}
			said[line] = true
		}
	}
	f := fmt.Sprintf("%s%d.txt", ProxyLists, l.Local)
	h.files[f] = b.String()
	return " crt-list " + f + strict
}

// namesFor lists those of hosts that a certificate is good for, or all when it has
// none of them.
func (h *proxyConf) namesFor(certificate string, hosts []string) string {
	fits := slices.Clone(hosts)
	if x, ok := model.CertificateNamed(h.c, certificate); ok {
		fits = slices.DeleteFunc(fits, func(n string) bool { return !model.CertificateFits(x, n) })
	}
	if len(fits) == 0 {
		fits = hosts
	}
	return " " + strings.ToLower(strings.Join(fits, " "))
}

// tlsOptions are the rules about encryption that only count for s.
func (h *proxyConf) tlsOptions(s api.PublishedService) string {
	w := model.WebsiteOf(h.c, s)
	if w.Tls == nil || s.Mode != "https" {
		return ""
	}
	var out []string
	if w.Tls.Minimum != nil && *w.Tls.Minimum == api.ProxyTlsMinimumN13 {
		out = append(out, "ssl-min-ver TLSv1.3")
	}
	if pem := model.ClientAuthorities(h.c, w.Tls); pem != "" {
		// Required as well. Visitors without one then get an explanation
		// instead of a connection that breaks.
		f := ProxyClients + strings.ReplaceAll(w.Name, "/", ":") + ".pem"
		h.files[f] = pem
		out = append(out, "verify optional ca-file "+f)
	}
	return strings.Join(out, " ")
}

// severalClientAuthorities says whether a visitor could show a certificate for one
// website and then go on to another one that asks for a different one.
func severalClientAuthorities(c model.Config) bool {
	first := ""
	for _, s := range model.Published(c) {
		pem := model.ClientAuthorities(c, model.WebsiteOf(c, s).Tls)
		if pem == "" {
			continue
		}
		if first != "" && pem != first {
			return true
		}
		first = pem
	}
	return false
}

// strictNames checks what the encryption alone cannot: a request can name another
// website than the connection that it comes over.
func (h *proxyConf) strictNames(services []api.PublishedService) {
	for _, s := range services {
		if h.tlsOptions(s) == "" {
			continue
		}
		is := isService(s)
		h.line("    http-request return status 421 if %s !{ ssl_fc_sni,lower,rtrim(.),strcmp(txn.host) eq 0 }", is)
		if t := model.WebsiteOf(h.c, s).Tls; t.ClientCertificates != nil && *t.ClientCertificates != "" {
			h.line("    http-request deny status 403 if %s { ssl_c_used } !{ ssl_c_verify 0 }", is)
			if *t.ClientCertificates == api.ProxyTlsClientCertificatesRequired {
				h.line(`    http-request return status 403 content-type text/plain string "This website needs a certificate on your device." if %s !{ ssl_c_used }`, is)
			}
		}
	}
}

var addressHeaders = map[api.ProxyVisitorAddressFrom]string{
	api.ProxyVisitorAddressFromXForwardedFor:  "req.hdr_ip(x-forwarded-for,-1)",
	api.ProxyVisitorAddressFromXRealIp:        "req.hdr_ip(x-real-ip)",
	api.ProxyVisitorAddressFromCfConnectingIp: "req.hdr_ip(cf-connecting-ip)",
	api.ProxyVisitorAddressFromTrueClientIp:   "req.hdr_ip(true-client-ip)",
}

// visitorAddress takes the address of visitors from a header. The sources of a
// policy still mean who connects, so this comes after them.
func (h *proxyConf) visitorAddress(services []api.PublishedService) {
	for _, s := range services {
		a := model.WebsiteOf(h.c, s).VisitorAddress
		if a == nil || a.From == nil || addressHeaders[*a.From] == "" || len(model.List(a.Trusted)) == 0 {
			continue
		}
		h.line("    http-request set-src %s if %s { src%s }", addressHeaders[*a.From], isService(s), objectFiles(model.List(a.Trusted)))
	}
}

// chooseRoutes finds the route of a request, in the order of the configuration.
func (h *proxyConf) chooseRoutes(services []api.PublishedService) {
	for _, s := range services {
		for _, r := range model.RoutesOf(h.c, s) {
			cond := isService(s) + " !{ var(txn.route) -m found }"
			if hosts := model.List(r.HostNames); len(hosts) > 0 {
				var exact, below []string
				for _, n := range hosts {
					if parent, ok := strings.CutPrefix(strings.ToLower(n), "*"); ok {
						below = append(below, regexp.QuoteMeta(parent))
					} else {
						exact = append(exact, regexp.QuoteMeta(strings.ToLower(n)))
					}
				}
				var of []string
				if len(exact) > 0 {
					of = append(of, "(?:"+strings.Join(exact, "|")+")")
				}
				if len(below) > 0 {
					of = append(of, ".*(?:"+strings.Join(below, "|")+")")
				}
				cond += " { var(txn.host) -m reg " + text("^(?:"+strings.Join(of, "|")+")$") + " }"
			}
			if p := model.Str(r.Path); p != "" {
				switch matchOf(r) {
				case api.ProxyRouteMatchRegex:
					cond += " { var(txn.path) -m reg " + text("(?:"+p+")") + " }"
				case api.ProxyRouteMatchExact:
					cond += " { var(txn.path) -m str " + cmp.Or(cleaned(p), "/") + " }"
				default:
					if p = cleaned(p); p != "" {
						cond += fmt.Sprintf(" { var(txn.path),concat(/) -m beg %s/ }", p)
					}
				}
			}
			if m := model.List(r.Methods); len(m) > 0 {
				cond += " { method " + strings.Join(m, " ") + " }"
			}
			for _, x := range model.List(r.Headers) {
				cond += matching("req.fhdr("+x.Name+")", x)
			}
			for _, x := range model.List(r.Query) {
				cond += matching(text("url_param("+x.Name+")"), x)
			}
			if o := model.List(r.Sources); len(o) > 0 {
				cond += " { src" + objectFiles(o) + " }"
			}
			if r.Percent != nil {
				cond += fmt.Sprintf(" { rand(100) lt %d }", *r.Percent)
			}
			h.line("    http-request set-var(txn.route) str(%s) if %s", routeName(s, r), cond)
		}
	}
}

func matching(sample string, x api.ProxyMatch) string {
	if model.Str(x.Value) == "" {
		return " { " + sample + " -m found }"
	}
	return " { " + sample + " -m reg " + wildcard(*x.Value) + " }"
}

func matchOf(r api.ProxyRoute) api.ProxyRouteMatch {
	if r.Match == nil || *r.Match == "" {
		return api.ProxyRouteMatchPrefix
	}
	return *r.Match
}

// limitTable is a counter for each visitor.
type limitTable struct {
	name    string
	seconds int
}

// limit refuses what is too much. counter is the one of the proxy to use.
func (h *proxyConf) limit(l *api.ProxyLimits, table, is, body string, counter int) {
	if l == nil {
		return
	}
	if l.Requests != nil {
		seconds := 10
		if l.Seconds != nil {
			seconds = *l.Seconds
		}
		name := "limit_" + strings.TrimPrefix(table, ProxyBackend)
		if !slices.ContainsFunc(h.tables, func(t limitTable) bool { return t.name == name }) {
			h.tables = append(h.tables, limitTable{name, seconds})
		}
		h.line("    http-request track-sc%d src,ipmask(32,64) table %s if %s", counter, name, is)
		h.line(`    http-request return status 429 content-type text/plain string "Too many requests. Try again later." hdr Retry-After %d if %s { sc%d_http_req_rate(%s) gt %d }`, seconds, is, counter, name, *l.Requests)
	}
	if ends := model.Extensions(h.c, model.List(l.BlockFileTypes)); len(ends) > 0 {
		// With a dot at the end, Windows opens the same file.
		// HAProxy takes 64 words in a line.
		for some := range slices.Chunk(ends, 25) {
			h.line(`    http-request deny status 403 if %s { var(txn.path),lower,rtrim(.) -m end .%s }`, is, strings.Join(some, " ."))
		}
	}
	if l.BodyKilobytes != nil {
		h.line("    http-request return status 413 if %s { req.hdr_val(content-length) gt %d }", body, int64(*l.BodyKilobytes)*1024)
		// Newer versions of HTTP have no word for an upload of unknown size.
		unknown := body + " !{ req.hdr(content-length) -m found }"
		h.line("    http-request return status 411 if %s { req.hdr(transfer-encoding) -m found }", body)
		h.line("    http-request return status 411 if %s { req.ver -m beg 2 3 } { method POST PUT PATCH }", unknown)
		h.line("    http-request return status 411 if %s { req.body_len gt 0 }", unknown)
	}
}

func (h *proxyConf) limits(services []api.PublishedService) {
	for _, s := range services {
		is := isService(s)
		// The largest upload of a route counts instead of that of the website.
		var own []string
		for _, r := range model.RoutesOf(h.c, s) {
			if r.Limits != nil && r.Limits.BodyKilobytes != nil {
				own = append(own, routeName(s, r))
			}
		}
		body := is
		if len(own) > 0 {
			body += " !{ var(txn.route) -m str " + strings.Join(own, " ") + " }"
		}
		h.limit(model.WebsiteOf(h.c, s).Limits, BackendOf(s.Name), is, body, 0)
		for _, r := range model.RoutesOf(h.c, s) {
			h.limit(r.Limits, routeName(s, r), isRoute(s, r), isRoute(s, r), 1)
		}
	}
}

// accounts asks for a name and a password.
func (h *proxyConf) accounts(services []api.PublishedService) {
	for _, s := range services {
		w := model.WebsiteOf(h.c, s)
		if len(model.List(w.Accounts)) == 0 || s.Mode != "https" && s.Mode != "http" {
			continue
		}
		list := "accounts_" + strings.ReplaceAll(w.Name, "/", ":") // as in the names of those from a cluster
		h.userlists[list] = model.List(w.Accounts)
		is := isService(s)
		h.line("    http-request auth realm %s if %s !{ http_auth(%s) }", w.Name, is, list)
		// The servers learn who it is, but not the password.
		h.line("    http-request set-header %s %%[http_auth_user] if %s", VisitorHeader, is)
		h.line("    http-request del-header Authorization if %s", is)
	}
}

// answerRoutes answers the requests that need no server.
func (h *proxyConf) answerRoutes(services []api.PublishedService) {
	for _, s := range services {
		for _, r := range model.RoutesOf(h.c, s) {
			if model.Proxies(r) {
				continue
			}
			if *r.Action == api.ProxyRouteActionRedirect {
				code := 302
				if r.Status != nil {
					code = *r.Status
				}
				to := format(model.Str(r.Location), map[string]string{"host": "var(txn.host)", "path": "path", "query": "query", "uri": "pathq"})
				h.line("    http-request redirect location %s code %d if %s", to, code, isRoute(s, r))
				continue
			}
			code := 200
			if r.Status != nil {
				code = *r.Status
			}
			what := ""
			if t := model.Str(r.Text); t != "" && code != 204 && code != 304 {
				what = fmt.Sprintf(" content-type %s string %s", text(cmp.Or(model.Str(r.ContentType), "text/plain; charset=utf-8")), text(t))
			}
			h.line("    http-request return status %d%s if %s", code, what, isRoute(s, r))
		}
	}
}

// headers sets what the configuration says about headers, in both directions.
func (h *proxyConf) headers(services []api.PublishedService, secure bool) {
	scheme := "http"
	if secure {
		scheme = "https"
	}
	holders := map[string]string{"client": "src", "host": "var(txn.host)", "path": "var(txn.uri),field(1,?)", "uri": "var(txn.uri)", "scheme": "str(" + scheme + ")", "certificate": "ssl_c_s_dn(cn)"}
	set := func(rule, is string, l []api.ProxyHeader) {
		for _, x := range l {
			if model.Str(x.Value) == "" {
				h.line("    %s del-header %s if %s", rule, x.Name, is)
			} else {
				h.line("    %s set-header %s %s if %s", rule, x.Name, format(*x.Value, holders), is)
			}
		}
	}
	if slices.ContainsFunc(services, func(s api.PublishedService) bool {
		w := model.WebsiteOf(h.c, s)
		return len(model.List(w.RequestHeaders))+len(model.List(w.ResponseHeaders)) > 0
	}) {
		h.line("    http-request set-var(txn.uri) pathq")
	}
	for _, s := range services {
		w, is := model.WebsiteOf(h.c, s), isService(s)
		set("http-request", is, model.List(w.RequestHeaders))
		if secure && w.Tls != nil && w.Tls.HstsDays != nil {
			hsts := fmt.Sprintf("max-age=%d", *w.Tls.HstsDays*86400)
			if model.Bool(w.Tls.HstsSubdomains) {
				hsts += "; includeSubDomains"
			}
			if model.Bool(w.Tls.HstsPreload) {
				hsts += "; preload"
			}
			h.line("    http-after-response set-header Strict-Transport-Security %s if %s", text(hsts), is)
		}
		if model.Bool(w.SecurityHeaders) {
			for _, x := range [][2]string{{"X-Content-Type-Options", "nosniff"}, {"X-Frame-Options", "SAMEORIGIN"}, {"Referrer-Policy", "strict-origin-when-cross-origin"}} {
				h.line("    http-after-response set-header %s %s if %s !{ res.hdr(%s) -m found }", x[0], x[1], is, x[0])
			}
		}
		set("http-after-response", is, model.List(w.ResponseHeaders))
	}
}

// websiteBackend changes requests for the servers, and their answers. s is a
// service, or one of its routes under routeName.
func (h *proxyConf) websiteBackend(s api.PublishedService) {
	if s.Mode != "https" && s.Mode != "http" {
		return
	}
	w := model.WebsiteOf(h.c, s)
	name, route, _ := strings.Cut(s.Name, "::")
	s.Name = name
	var r api.ProxyRoute
	for _, x := range model.RoutesOf(h.c, s) {
		if x.Name == route {
			r = x
		}
	}
	id := strings.TrimPrefix(BackendOf(name), ProxyBackend)
	if route != "" {
		id += "::" + route
	}
	if n := w.CacheMegabytes; n != nil && !model.AsksVisitors(s) {
		h.caches = append(h.caches, fmt.Sprintf("\ncache cache_%s\n    total-max-size %d\n    max-object-size %d\n    max-age %d\n    process-vary on", id, *n, min(*n*1048576/2, 8<<20), cmp.Or(model.Int(w.CacheSeconds), 60)))
		h.line("    filter cache cache_%s", id)
		if model.Bool(w.Compression) {
			h.line("    filter compression")
		}
		h.line("    http-request cache-use cache_%s\n    http-response cache-store cache_%[1]s", id)
	}
	if model.Bool(w.Compression) {
		h.line("    compression algo gzip\n    compression type text/html text/plain text/css text/javascript text/xml application/javascript application/json application/xml application/manifest+json image/svg+xml")
	}
	host := cmp.Or(model.Str(r.HostHeader), model.Str(w.HostHeader))
	if host != "" {
		h.line("    http-request set-header Host %s", host)
		// Servers then lead browsers to that name.
		h.line("    http-response replace-header Location %s %s", text("(?i)^https?://"+regexp.QuoteMeta(host)+"(?::[0-9]+)?/?(.*)$"), text(`/\1`))
	}
	if model.Str(r.Rewrite) == "" {
		return
	}
	to := strings.ReplaceAll(*r.Rewrite, "%", "%%")
	switch matchOf(r) {
	case api.ProxyRouteMatchExact:
		h.line("    http-request set-path %s", text(to))
	case api.ProxyRouteMatchRegex:
		// The route was found in the path as servers understand it. One that is
		// written in another way cannot be taken apart.
		re := text("(?:" + model.Str(r.Path) + ")")
		h.line("    http-request return status 400 if !{ path -m reg %s }", re)
		h.line("    http-request replace-path %s %s", text(model.Str(r.Path)), text(to))
	default:
		h.rewritePrefix(cleaned(model.Str(r.Path)), strings.TrimRight(*r.Rewrite, "/"))
	}
}

// rewritePrefix puts the path to in place of from, and the other way round where
// servers lead browsers to a path.
func (h *proxyConf) rewritePrefix(from, to string) {
	re := sent(from)
	h.line("    http-request set-var(txn.sent) path")
	h.line("    http-request return status 400 if !{ path -m reg %s }", text("^"+re+"(/|$)"))
	h.line("    http-request replace-path %s %s", text("^"+re+"/+(.*)$"), text(to+`/\1`))
	if from == "" {
		return
	}
	h.line("    http-request set-path %s if { var(txn.sent) -m reg %s }", cmp.Or(to, "/"), text("^"+re+"$"))
	h.line("    http-request set-header X-Forwarded-Prefix %s", from)
	h.line("    http-response replace-header Location %s %s if { res.hdr(location),field(3,/),field(1,:),lower,strcmp(txn.host) eq 0 }", text("(?i)^https?://[^/]+/?(.*)$"), text(`/\1`))
	// A server that knows about the path in front of it has it in its answers.
	not := "(?!" + regexp.QuoteMeta(from) + "(?:[/?#;]|$))"
	h.line("    http-response replace-header Location %s %s", text("^"+not+regexp.QuoteMeta(to)+"(/(?!/).*|[?#].*|)$"), text(from+`\1`))
	h.line("    http-response replace-header Set-Cookie %s %s", text("(?i)^(.*; *path=)"+not+regexp.QuoteMeta(to)+"(/?)((?:[^/].*)?)$"), text(`\1`+from+`\2\3`))
}

// afterwards writes the sections that the websites need besides their own.
func (h *proxyConf) afterwards() {
	for _, t := range h.tables {
		h.line("\nbackend %s\n    stick-table type ipv6 size 100k expire %ds store http_req_rate(%ds)", t.name, t.seconds, t.seconds)
	}
	for _, c := range h.caches {
		h.line("%s", c)
	}
	var names []string
	for n := range h.userlists {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		h.line("\nuserlist %s", n)
		for _, a := range h.userlists[n] {
			h.line("    user %s insecure-password %s", a.Name, text(a.Password))
		}
	}
}

// inspectedRoute takes the route along through the web firewall.
func (h *proxyConf) inspectedRoute(services []api.PublishedService) {
	on := h.routeBackends(services)
	if len(on) == 0 {
		return
	}
	h.line("    http-request set-var(txn.host) %s", cleanHost)
	for _, s := range services {
		for _, r := range model.RoutesOf(h.c, s) {
			if ownBackend(r) {
				h.line("    http-request set-var(txn.route) str(%s) if %s { req.hdr(%s) -m str %[1]s }", routeName(s, r), isService(s), webfirewall.HeaderRoute)
			}
		}
	}
	h.line("    http-request del-header %s", webfirewall.HeaderRoute)
	h.line("    use_backend %%[var(txn.route)] if { var(txn.route) -m found }")
}
