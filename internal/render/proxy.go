package render

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
)

const (
	ProxyUnit = "kvguard-proxy.service"
	ProxyFile = GeneratedDir + "/haproxy.cfg"
	// ProxySources starts the names of files with the contents of objects.
	ProxySources = GeneratedDir + "/haproxy-sources-"
	ProxySocket  = "/run/kvguard-proxy/stats.sock"
	// ProxyRing has every request for the reports, also those that are not logged.
	ProxyRing = "requests"
	// ProxyBackend starts the names of published services in the proxy.
	ProxyBackend = "svc_"
	// CertificateDir has a certificate with its key in each .pem file.
	CertificateDir = "/var/lib/kvguard/certificates"

	challengePath = "/.well-known/acme-challenge/"
	acmeProtocol  = "acme-tls/1"
	// innerAddress is only for the proxy itself, which passes connections to it
	// after looking at how they begin.
	innerAddress = "127.0.0.2"
	// maxServers limits how many servers come from one address object.
	maxServers = 64
)

func init() {
	features = append(features, proxy)
	inputRules = append(inputRules, proxyInput)
	objectUsers = append(objectUsers, proxySources)
}

func proxySources(c model.Config) []string {
	var out []string
	for _, s := range model.Published(c) {
		out = append(out, model.List(s.Sources)...)
	}
	return append(out, model.WebsiteSources(c)...)
}

// challenges are the ports where a certificate authority comes in, and where the
// control service answers it.
var challenges = []struct{ port, local int }{{80, model.ChallengePort}, {443, model.TLSChallengePort}}

func proxyInput(c model.Config) []string {
	var ports, quic []string
	for _, l := range model.Listeners(c) {
		ports = append(ports, strconv.Itoa(l.Local))
		if l.HTTP3(c) {
			quic = append(quic, strconv.Itoa(l.Local))
		}
	}
	for _, x := range challenges {
		if len(model.ChallengeZones(c, x.port)) > 0 {
			ports = append(ports, strconv.Itoa(x.local))
		}
	}
	if len(ports) == 0 {
		return nil
	}
	// Only traffic that a rule sent there, not someone who tries these ports.
	out := []string{fmt.Sprintf("ct status dnat tcp dport { %s } accept", strings.Join(ports, ", "))}
	if len(quic) > 0 {
		out = append(out, fmt.Sprintf("ct status dnat udp dport { %s } accept", strings.Join(quic, ", ")))
	}
	return out
}

// proxyRedirects sends traffic for published services to the proxy.
func (n *nft) proxyRedirects() []string {
	c := n.c
	zones := map[string]api.Zone{}
	for _, z := range c.Zones {
		if len(z.Interfaces) > 0 {
			zones[z.Name] = z
		}
	}
	var out []string
	for _, l := range model.Listeners(c) {
		z, ok := zones[l.Zone]
		if !ok {
			continue
		}
		m := "iifname " + quoted(z.Interfaces) + " "
		switch {
		case l.Address.Is4():
			m += fmt.Sprintf("ip daddr %s ", l.Address)
		case l.Address.IsValid():
			m += fmt.Sprintf("ip6 daddr %s ", l.Address)
		case model.Manages(c, z, l.Port):
			// On the address where this zone manages the firewall, the
			// firewall itself keeps answering.
			m += "fib daddr type local fib daddr . iif type != local "
		default:
			m += "fib daddr type local "
		}
		first := len(out)
		out = append(out, n.refusedBefore(l, m)...)
		to := fmt.Sprintf("tcp dport %d %sredirect to :%d", l.Port, counted(l), l.Local)
		sources := l.Sources()
		// Which of the policies behind a port the visitor wants shows only later,
		// so the limits of all of them count.
		for _, p := range guardsOf(l) {
			out = append(out, fmt.Sprintf("%stcp dport %d jump guard_%s", m, l.Port, p))
		}
		if len(sources) == 0 {
			out = append(out, m+to)
		}
		for _, s := range sources {
			if !l.Address.Is6() {
				out = append(out, fmt.Sprintf("%sip saddr @%s %s", m, setName(true, s), to))
			}
			if !l.Address.Is4() {
				out = append(out, fmt.Sprintf("%sip6 saddr @%s %s", m, setName(false, s), to))
			}
		}
		if l.HTTP3(c) {
			// HTTP/3 uses UDP on the same port, and the same policies decide about it.
			for _, rule := range out[first:] {
				out = append(out, strings.ReplaceAll(rule, "tcp dport", "udp dport"))
			}
		}
	}
	for _, x := range challenges {
		for _, n := range model.ChallengeZones(c, x.port) {
			z, ok := zones[n]
			if !ok {
				continue
			}
			own := ""
			if model.Manages(c, z, x.port) || x.port == 443 && model.RedirectsToWeb(c, z) {
				// The web interface, or what sends browsers there, answers the authority itself.
				own = "fib daddr . iif type != local "
			}
			out = append(out, fmt.Sprintf("iifname %s fib daddr type local %stcp dport %d redirect to :%d", quoted(z.Interfaces), own, x.port, x.local))
		}
	}
	return out
}

// offeredBy names the policy behind a listener, if it is only one.
func offeredBy(l model.Listener) string {
	name := ""
	for _, s := range l.All() {
		p := model.PolicyOf(s.Name)
		if model.OfPortal(s.Name) {
			return "" // no policy decides about it
		}
		if name != "" && p != name {
			return ""
		}
		name = p
	}
	return name
}

// guardsOf names the policies behind a listener that have limits.
func guardsOf(l model.Listener) []string {
	var out []string
	for _, s := range l.All() {
		if p := model.PolicyOf(s.Name); s.Guard != nil && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// counted counts and logs what goes to the only policy behind a listener.
func counted(l model.Listener) string {
	name := offeredBy(l)
	if name == "" {
		return ""
	}
	out := "counter name policy_" + name + " "
	if len(l.Services) > 0 && model.Bool(l.Services[0].Log) {
		out += logTo(true, name, api.EventActionAllow) + " "
	}
	return out
}

// refusedBefore writes the policies that refuse traffic to the servers of a
// listener, and come before the one that publishes them. The proxy would
// otherwise answer before any policy between those zones is asked.
func (n *nft) refusedBefore(l model.Listener, start string) []string {
	var out []string
	for _, p := range model.Before(n.c, l) {
		verdict := during(p.During) + n.tagged(p.Tags) + "counter name policy_" + p.Name + " "
		if model.Bool(p.Log) {
			verdict += logTo(true, p.Name, api.EventAction(p.Action)) + " "
		}
		for _, m := range marked(p.Dscp, each(fromUsers(p.Name, p.Users, true), n.match(p.Sources, p.Destinations, p.Services, ""))) {
			if l.Address.IsValid() && otherFamily(m, l.Address.Is4()) || otherFamily(m, true) && otherFamily(m, false) || !tcpOnly(m) {
				continue
			}
			out = append(out, fmt.Sprintf("%stcp dport %d %s%sdrop", start, l.Port, m, verdict))
		}
	}
	return out
}

// tcpOnly reports whether a match can be true for tcp.
func tcpOnly(m string) bool {
	return !strings.Contains(m, "l4proto") && !strings.Contains(m, "udp ") || strings.Contains(m, "l4proto tcp")
}

// The list of modern programs that Mozilla calls intermediate.
const ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"

type proxyConf struct {
	strings.Builder
	c        model.Config
	contents objects.Contents
	certs    map[string]string // files by name
	quiet    string            // level of what a service does not log
	// What the websites need besides the text, see website.go.
	files     map[string]string
	tables    []limitTable
	caches    []string
	userlists map[string][]api.ProxyAccount
}

func (h *proxyConf) line(format string, args ...any) { fmt.Fprintf(h, format+"\n", args...) }

// BackendOf is the name of a service in HAProxy, which takes no slash there.
func BackendOf(service string) string { return ProxyBackend + strings.ReplaceAll(service, "/", ":") }

func proxy(r *Rendered, c model.Config, contents objects.Contents) {
	services := model.Published(c)
	if len(services) == 0 {
		return
	}
	h := &proxyConf{c: c, contents: contents, certs: map[string]string{}, files: map[string]string{}, userlists: map[string][]api.ProxyAccount{}}
	for _, x := range model.Items(c.Certificates) {
		h.certs[x.Name] = CertificateDir + "/" + model.CertificateID(c, x) + ".pem"
	}
	h.WriteString(header)
	ring := ""
	if h.quiet = "silent"; model.Reports(c) {
		ring, h.quiet = "\n    log ring@"+ProxyRing+" format raw daemon debug", "debug"
	}
	// The OpenSSL of Debian does HTTP/3 without early data.
	more := ""
	if slices.ContainsFunc(model.Listeners(c), func(l model.Listener) bool { return l.HTTP3(c) }) {
		more += "\n    limited-quic"
	}
	if severalClientAuthorities(c) {
		// A session that began at one website would count as signed in at another.
		more += "\n    tune.ssl.cachesize 0"
	}
	h.line(`global
    log stderr format raw daemon info%s
    stats socket %s mode 600 level admin
    user haproxy
    group haproxy
    chroot /var/lib/haproxy
    maxconn 10000
    hard-stop-after 30m
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-bind-ciphers %s
    ssl-default-server-options ssl-min-ver TLSv1.2%s

defaults
    log global
    mode tcp
    option dontlognull
    timeout connect 5s
    timeout queue 10s
    timeout client 60s
    timeout server 60s
    timeout http-request 10s
    timeout http-keep-alive 60s
    timeout tunnel 1h
    timeout client-fin 30s
    timeout check 5s
    default-server init-addr last,libc,none resolvers firewall

resolvers firewall
    nameserver local 127.0.0.1:53
    accepted_payload_size 1232
    hold valid 30s`, ring, ProxySocket, ciphers, more)
	if ring != "" {
		h.line("\nring %s\n    format raw\n    maxlen 2000\n    size 1048576", ProxyRing)
	}
	challenge, tlsChallenge := false, false
	for _, l := range model.Listeners(c) {
		h.listener(l)
		challenge = challenge || l.Port == 80 && l.HTTP()
		tlsChallenge = tlsChallenge || l.Challenged(c)
	}
	if tlsChallenge {
		h.line("\nbackend challenge_tls\n    server firewall 127.0.0.1:%d", model.TLSChallengePort)
	}
	if challenge {
		h.line("\nbackend challenge\n    mode http\n    server firewall 127.0.0.1:%d", model.ChallengePort)
	}
	for _, s := range services {
		h.backend(s)
		for _, x := range model.RoutesOf(c, s) {
			if !ownBackend(x) {
				continue
			}
			t := s
			if pool, ok := model.PoolNamed(c, model.Str(x.Pool)); ok {
				t = model.WithPool(s, pool)
			}
			t.Name = s.Name + "::" + x.Name
			h.backend(t)
		}
	}
	h.inspection()
	h.visitorPage()
	h.afterwards()
	webFirewall(r, c)
	files := []string{ProxyFile}
	mode := os.FileMode(0o644)
	if len(h.userlists) > 0 {
		mode = 0o600 // it has passwords
	}
	r.Files[ProxyFile] = File{Content: h.String(), Mode: mode}
	for f, s := range h.files {
		r.Files[f] = File{Content: s, Mode: 0o644}
		files = append(files, f)
	}
	for _, o := range proxySources(c) {
		var b strings.Builder
		for _, rg := range contents[o] {
			for _, p := range rg.Prefixes() {
				fmt.Fprintln(&b, p)
			}
		}
		f := ProxySources + o + ".txt"
		r.Files[f] = File{Content: b.String(), Mode: 0o644}
		files = append(files, f)
	}
	slices.Sort(files)
	r.Units = append(r.Units, Unit{Name: ProxyUnit, Files: slices.Compact(files), Reload: true})
}

// match is one way to reach a service. The most exact one is tried first.
type match struct {
	service, host, path string
}

func matches(services []api.PublishedService) []match {
	var out []match
	for _, s := range services {
		// Written the way that requests are compared.
		under := cleaned(model.Str(s.Path))
		hosts := model.List(s.HostNames)
		if len(hosts) == 0 {
			hosts = []string{""}
		}
		for _, n := range hosts {
			out = append(out, match{s.Name, strings.ToLower(n), under})
		}
	}
	class := func(m match) int {
		switch {
		case m.host == "":
			return 2
		case strings.HasPrefix(m.host, "*"):
			return 1
		}
		return 0
	}
	slices.SortStableFunc(out, func(a, b match) int {
		return cmp.Or(cmp.Compare(class(a), class(b)), cmp.Compare(len(b.host), len(a.host)), cmp.Compare(len(b.path), len(a.path)))
	})
	return out
}

// condition compares sample, a host name, with the name in m.
func (m match) condition(sample string) string {
	if m.host == "" {
		return ""
	}
	if parent, ok := strings.CutPrefix(m.host, "*"); ok {
		return fmt.Sprintf(" { %s -m end %s }", sample, parent)
	}
	return fmt.Sprintf(" { %s -m str %s }", sample, m.host)
}

func sourceFiles(s api.PublishedService) string {
	var b strings.Builder
	for _, o := range model.List(s.Sources) {
		b.WriteString(" -f " + ProxySources + o + ".txt")
	}
	return b.String()
}

func (h *proxyConf) listener(l model.Listener) {
	where := "any address"
	if l.Address.IsValid() {
		where = l.Address.String()
	}
	h.line("\n# Zone %s, %s, port %d", l.Zone, where, l.Port)
	mode := l.Mode()
	passed := l.With("tls-passthrough")
	mixed := mode == "https" && len(passed) > 0
	front := l.Challenged(h.c) && (mode == "https" || mode == "tls") || mixed
	if front {
		// The authority asks for a protocol that only the control service speaks, and
		// some servers handle the encryption themselves, so this has to be known
		// before it starts.
		h.line("frontend front_%[1]d\n    bind 0.0.0.0:%[1]d\n    bind :::%[1]d v6only", l.Local)
		h.expectProxy(l)
		if mixed {
			h.logTCP("%[var(txn.svc)]")
		} else {
			h.line("    no log")
		}
		h.line("    tcp-request inspect-delay 5s")
		if mixed {
			h.line("    tcp-request content set-log-level silent")
			h.passthrough(l, l.Services, passed)
		}
		h.line("    tcp-request content accept if { req.ssl_hello_type 1 }")
		if l.Challenged(h.c) {
			h.line("    use_backend challenge_tls if { req.ssl_alpn %s }", acmeProtocol)
		}
		if mixed {
			h.line("    use_backend %s%%[var(txn.svc),regsub(/,:)] if { var(txn.svc) -m str %s }", ProxyBackend, names(passed))
		}
		h.line("    default_backend inner_%[1]d\n\nbackend inner_%[1]d\n    server inner %[2]s:%[1]d send-proxy-v2\n", l.Local, innerAddress)
	}
	h.line("frontend port_%d", l.Local)
	// Two sockets, because one for both would show IPv4 visitors to the
	// servers as IPv6 addresses.
	bind := func(options string) {
		if front {
			h.line("    bind %s:%d accept-proxy%s", innerAddress, l.Local, options)
			return
		}
		h.line("    bind 0.0.0.0:%d%s\n    bind :::%d v6only%s", l.Local, options, l.Local, options)
		h.expectProxy(l)
	}
	switch mode {
	case "http":
		bind("")
		h.web(l, false)
	case "https":
		l.Services = l.With("https")
		crt := h.certificates(l, l.Services)
		bind(" ssl" + crt + " alpn h2,http/1.1")
		if l.HTTP3(h.c) {
			h.line("    bind quic4@0.0.0.0:%d ssl%s alpn h3\n    bind quic6@:::%[1]d v6only ssl%[2]s alpn h3", l.Local, crt)
			h.line(`    http-after-response set-header Alt-Svc "h3=\":%d\"; ma=86400"`, l.Port)
		}
		h.web(l, true)
	case "tls", "tcp":
		s := l.Services[0]
		if mode == "tls" {
			bind(" ssl crt " + h.certs[model.Str(s.Certificate)])
		} else {
			bind("")
		}
		switch {
		case model.Bool(s.Log):
			h.logTCP(s.Name)
		case model.Reports(h.c):
			h.logTCP(s.Name)
			h.line("    tcp-request content set-log-level %s", h.quiet)
		default:
			h.line("    no log")
		}
		if f := sourceFiles(s); f != "" {
			h.line("    tcp-request connection reject if !{ src%s }", f)
		}
		h.line("    default_backend %s", BackendOf(s.Name))
	case "tls-passthrough":
		bind("")
		h.logTCP("%[var(txn.svc)]")
		h.line("    tcp-request inspect-delay 5s")
		h.line("    tcp-request content set-log-level %s", h.quiet)
		h.line("    tcp-request content reject if !{ req.ssl_hello_type 1 }")
		if l.Challenged(h.c) {
			h.line("    tcp-request content accept if { req.ssl_alpn %s }", acmeProtocol)
		}
		h.passthrough(l, l.Services, l.Services)
		if l.Challenged(h.c) {
			h.line("    use_backend challenge_tls if { req.ssl_alpn %s }", acmeProtocol)
		}
		h.line("    use_backend %s%%[var(txn.svc),regsub(/,:)]", ProxyBackend)
	}
}

// passthrough finds the service of a connection by the name in it. among are all
// that share the port, and passed those that keep their encryption.
func (h *proxyConf) passthrough(l model.Listener, among, passed []api.PublishedService) {
	for _, m := range matches(among) {
		h.line("    tcp-request content set-var(txn.svc) str(%s) if !{ var(txn.svc) -m found }%s", m.service, m.condition("req.ssl_sni,lower"))
	}
	if len(among) == len(passed) {
		h.line("    tcp-request content reject if !{ var(txn.svc) -m found }")
	}
	for _, s := range passed {
		if f := sourceFiles(s); f != "" {
			h.line("    tcp-request content reject if { var(txn.svc) -m str %s } !{ src%s }", s.Name, f)
		}
		if model.Bool(s.Log) {
			h.line("    tcp-request content set-log-level info if { var(txn.svc) -m str %s }", s.Name)
		} else if len(among) != len(passed) && h.quiet != "silent" {
			h.line("    tcp-request content set-log-level %s if { var(txn.svc) -m str %s }", h.quiet, s.Name)
		}
	}
}

func (h *proxyConf) logTCP(service string) {
	h.line(`    log-format "ngfw service=%s source=%%ci server=%%s ms=%%Tt received=%%U sent=%%B end=%%ts"`, service)
}

// cleanHost and cleanPath are the name and the path of a request as the servers
// understand them. Many servers read /%61dmin, //admin, /./admin and /admin;x as
// /admin, and a name with a dot at the end as the one without. Compared as they
// were sent, such requests would pass by the service that restricts /admin.
const (
	cleanHost = `req.hdr(host),field(1,:),lower,rtrim(.)`
	cleanPath = `'path,url_dec,regsub("\\x5c",/,g),regsub(";[^/]*",,g),regsub("//+",/,g),regsub("(/[.])+/",/,g)'`
)

// web writes what happens to requests, either encrypted or not.
func (h *proxyConf) web(l model.Listener, secure bool) {
	h.line("    mode http")
	user := ""
	if asksVisitors(l) {
		user = " user=%{+Q}[var(txn.user)]"
	}
	h.line(`    log-format "ngfw service=%%[var(txn.svc)] source=%%ci method=%%HM host=%%[var(txn.host)] path=%%HP status=%%ST server=%%s ms=%%Ta sent=%%B%s"`, user)
	h.line("    http-request set-log-level %s", h.quiet)
	h.line("    http-request set-var(txn.host) %s", cleanHost)
	h.line("    http-request set-var(txn.path) %s", cleanPath)
	challenge := ""
	if l.Port == 80 {
		h.line("    acl challenge path_beg %s", challengePath)
		challenge = " !challenge"
	}
	// Otherwise /shop/../admin could pass as a path below /shop.
	h.line("    http-request deny status 400 if !{ var(txn.path) -m found } or { var(txn.path) -m sub /../ } or { var(txn.path) -m end /.. }")
	for _, m := range matches(l.All()) {
		cond := m.condition("var(txn.host)")
		if m.path != "" {
			cond += fmt.Sprintf(" { var(txn.path),concat(/) -m beg %s/ }", m.path)
		}
		h.line("    http-request set-var(txn.svc) str(%s) if !{ var(txn.svc) -m found }%s", m.service, cond)
	}
	for _, s := range l.All() {
		is := fmt.Sprintf("{ var(txn.svc) -m str %s }", s.Name)
		if model.Bool(s.Log) {
			h.line("    http-request set-log-level info if %s", is)
		}
		if f := sourceFiles(s); f != "" {
			h.line("    http-request deny status 403 if %s !{ src%s }%s", is, f, challenge)
		}
	}
	own := challenge
	if asksVisitors(l) {
		h.line("    acl visitors var(txn.path) -m beg %s", model.VisitorPath)
		own += " !visitors"
	}
	h.line("    http-request deny status 404 if !{ var(txn.svc) -m found }%s", own)
	h.visitorAddress(l.All())
	for _, s := range l.Redirects {
		port := ""
		if s.Port != 443 {
			port = ":" + strconv.Itoa(s.Port)
		}
		h.line("    http-request redirect location https://%%[var(txn.host)]%s%%[capture.req.uri] code 301 if { var(txn.svc) -m str %s }%s", port, s.Name, challenge)
	}
	h.strictNames(l.Services)
	h.chooseRoutes(l.Services)
	h.limits(l.Services)
	// What a client says about itself is not to be believed.
	h.noVisitors()
	for _, n := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Port", "X-Real-IP", webfirewall.HeaderService, webfirewall.HeaderSource} {
		h.line("    http-request del-header %s", n)
	}
	proto := "http"
	if secure {
		proto = "https"
	}
	h.line("    option forwardfor")
	h.line("    http-request set-header X-Forwarded-Proto %s", proto)
	h.line("    http-request set-header X-Forwarded-Host %%[req.hdr(host)]")
	h.line("    http-request set-header X-Forwarded-Port %d", l.Port)
	h.accounts(l.Services)
	h.askVisitors(l)
	h.answerRoutes(l.Services)
	h.headers(l.Services, secure)
	inspected := h.inspect(l.Services)
	// HAProxy wants these last. The firewall's own pages come first.
	if challenge != "" {
		h.line("    use_backend challenge if challenge")
	}
	if asksVisitors(l) {
		h.line("    use_backend %s if visitors", visitorBackend)
	}
	if inspected != "" {
		h.line("    use_backend %s %s", inspectBackend, inspected)
	}
	if on := h.routeBackends(l.Services); len(on) > 0 {
		h.line("    use_backend %%[var(txn.route)] if { var(txn.route) -m str %s }", strings.Join(on, " "))
	}
	h.line("    use_backend %s%%[var(txn.svc),regsub(/,:)]", ProxyBackend)
}

func (h *proxyConf) backend(s api.PublishedService) {
	h.line("\nbackend %s", BackendOf(s.Name))
	web := s.Mode == "https" || s.Mode == "http"
	if web {
		h.line("    mode http")
	}
	balance := "roundrobin"
	if s.Balance != nil {
		switch *s.Balance {
		case "least-connections":
			balance = "leastconn"
		case "source":
			balance = "source\n    hash-type consistent"
		}
	}
	h.line("    balance %s", balance)
	sticky := web && model.Bool(s.Sticky)
	if sticky {
		secure := ""
		if s.Mode == "https" {
			secure = " secure"
		}
		h.line("    cookie kvguard-%s insert indirect nocache httponly%s", strings.NewReplacer("/", "-", ":", "-").Replace(s.Name), secure)
	}
	// Names to use where a health check has no visitor to take one from.
	checkName := ""
	for _, n := range model.List(s.HostNames) {
		if !strings.HasPrefix(n, "*") {
			checkName = n
			break
		}
	}
	if p := model.Str(s.HealthPath); web && p != "" {
		host := cmp.Or(checkName, "localhost")
		h.line("    option httpchk")
		h.line("    http-check send meth GET uri %s ver HTTP/1.1 hdr Host %s hdr User-Agent kuvryn-guard", p, host)
		h.line("    http-check expect status 200-399")
	}
	tls := ""
	if s.ServerTls != nil {
		switch *s.ServerTls {
		case "verify":
			tls = " ssl verify required ca-file /etc/ssl/certs/ca-certificates.crt"
		case "no-verify":
			tls = " ssl verify none"
		}
	}
	every := 5
	if s.HealthSeconds != nil {
		every = *s.HealthSeconds
	}
	h.websiteBackend(s)
	opened := h.portalBackend(s)
	for _, x := range s.Servers {
		for _, t := range h.targets(x) {
			if opened && !h.portalServer(s, x, &t) {
				continue
			}
			line := fmt.Sprintf("    server %s %s check inter %ds fall 3 rise 2 weight %d", t.name, t.address, every, cmp.Or(model.Int(x.Weight), 1))
			if t.address == anyAddress {
				line = "    server " + t.name + " " + anyAddress // found for each request, so there is nothing to check
			}
			if model.Bool(x.Backup) {
				line += " backup"
			}
			if model.Bool(x.Disabled) {
				line += " disabled"
			}
			if sticky {
				line += " cookie " + t.name
			}
			if tls != "" {
				line += tls
				sni, check := "ssl_fc_sni", checkName
				if web {
					sni = "req.hdr(host),field(1,:)"
				}
				if t.host != "" {
					sni, check = "str("+t.host+")", t.host
				}
				line += " sni " + sni
				if check != "" {
					line += " check-sni " + check
				}
			}
			h.line("%s", line)
		}
	}
}

type target struct{ name, address, host string }

// targets expands an address object into its addresses.
func (h *proxyConf) targets(x api.PublishedServer) []target {
	port := strconv.Itoa(x.Port)
	isObject := slices.ContainsFunc(h.c.Addresses, func(a api.Address) bool { return a.Name == x.Address })
	if !isObject {
		if _, err := netip.ParseAddr(x.Address); err != nil {
			return []target{{x.Name, x.Address + ":" + port, x.Address}}
		}
		return []target{{x.Name, net.JoinHostPort(x.Address, port), ""}}
	}
	var out []target
	for _, r := range h.contents[x.Address] {
		for a := r.From; a.IsValid() && a.Compare(r.To) <= 0; a = a.Next() {
			if len(out) == maxServers {
				return out
			}
			out = append(out, target{x.Name + "-" + a.String(), net.JoinHostPort(a.String(), port), ""})
		}
	}
	return out
}
