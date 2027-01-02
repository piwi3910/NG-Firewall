package render

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// proxyPeer is the proxy itself. When it reads a new configuration, the new
// process gets from the old one which visitor belongs to which server.
const proxyPeer = "firewall"

// tabled reports whether the proxy itself remembers the visitors of a service.
// With a cookie of its own, the browser does.
func tabled(s api.PublishedService) bool {
	p := model.PersistenceOf(model.PoolOf(s))
	return p != "" && p != api.ServerPoolPersistenceCookie
}

func (h *proxyConf) remembers(services []api.PublishedService) bool {
	return slices.ContainsFunc(services, tabled)
}

func (h *proxyConf) peers(services []api.PublishedService) {
	if h.remembers(services) {
		h.line("\npeers %[1]s\n    peer %[1]s 127.0.0.1:%[2]d", proxyPeer, model.ProxyPeerPort)
	}
}

// quotedWord writes text so that HAProxy reads it as one word, as it is.
func quotedWord(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(s) + `"`
}

// fileOf keeps text that the proxy reads from a file, and returns its path. The
// name follows from the text, so a service that several policies publish has one.
func (h *proxyConf) fileOf(kind, text, suffix string) string {
	sum := sha256.Sum256([]byte(text))
	f := ProxyFiles + kind + "-" + hex.EncodeToString(sum[:8]) + suffix
	h.files[f] = text
	return f
}

func (h *proxyConf) backend(s api.PublishedService) {
	pool := model.PoolOf(s)
	web := model.Web(s)
	h.line("\nbackend %s", BackendOf(s.Name))
	if web {
		h.line("    mode http")
	}
	h.line("    balance %s", algorithm(pool))
	h.persistence(s, pool)
	h.waiting(pool, web)
	if p := model.Str(pool.ErrorPage); web && p != "" {
		h.line("    http-error status 503 content-type \"text/html; charset=utf-8\" file %s", h.fileOf("page", p, ".html"))
	}
	// Names to use where a health check has no visitor to take one from.
	checkName := ""
	for _, n := range model.List(s.HostNames) {
		if !strings.HasPrefix(n, "*") {
			checkName = n
			break
		}
	}
	h.health(s, pool, checkName)
	options := h.serverOptions(s, pool)
	tls := h.serverTLS(s, pool, checkName)
	byCookie := web && model.PersistenceOf(pool) == api.ServerPoolPersistenceCookie
	h.websiteBackend(s)
	opened := h.portalBackend(s)
	for _, x := range pool.Servers {
		for _, t := range h.targets(x) {
			if opened && !h.portalServer(s, x, &t) {
				continue
			}
			weight := cmp.Or(model.Int(x.Weight), 1)
			if model.Bool(x.Draining) {
				weight = 0
			}
			line := fmt.Sprintf("    server %s %s%s weight %d", t.name, t.address, options, weight)
			n := model.Int(x.Instances)
			if t.address == anyAddress {
				line = "    server " + t.name + " " + anyAddress // found for each request, so there is nothing to check
			} else if n > 1 && t.host != "" {
				line = fmt.Sprintf("    server-template %s- 1-%d %s%s weight %d", t.name, n, t.address, options, weight)
			}
			if x.MaxConnections != nil {
				line += fmt.Sprintf(" maxconn %d", *x.MaxConnections)
			}
			if model.Bool(x.Backup) {
				line += " backup"
			}
			if model.Bool(x.Disabled) {
				line += " disabled"
			}
			if byCookie && !several(pool) {
				line += " cookie " + t.name
			}
			h.line("%s", line+tls(t))
		}
	}
}

func algorithm(pool api.ServerPool) string {
	by := model.Str(pool.BalanceBy)
	if pool.Balance != nil {
		switch *pool.Balance {
		case api.ServerPoolBalanceLeastConnections:
			return "leastconn"
		case api.ServerPoolBalanceSource:
			return "source\n    hash-type consistent"
		case api.ServerPoolBalanceRandom:
			return "random"
		case api.ServerPoolBalanceFirst:
			return "first"
		case api.ServerPoolBalancePath:
			return "uri\n    hash-type consistent"
		case api.ServerPoolBalanceParameter:
			return "url_param " + by + "\n    hash-type consistent"
		case api.ServerPoolBalanceHeader:
			return "hdr(" + by + ")\n    hash-type consistent"
		}
	}
	return "roundrobin"
}

// several reports whether a name in the pool stands for several servers. They
// have no names of their own, so the proxy makes the values of their cookies.
func several(pool api.ServerPool) bool {
	return slices.ContainsFunc(pool.Servers, func(x api.PublishedServer) bool { return model.Int(x.Instances) > 1 })
}

func (h *proxyConf) persistence(s api.PublishedService, pool api.ServerPool) {
	name := model.Str(pool.PersistenceName)
	minutes := cmp.Or(model.Int(pool.PersistenceMinutes), 30)
	table := func(kind string) {
		h.line("    stick-table type %s size 100k expire %dm peers %s", kind, minutes, proxyPeer)
	}
	switch p := model.PersistenceOf(pool); {
	case p == api.ServerPoolPersistenceSource:
		table("ipv6")
		h.line("    stick on src")
	case !model.Web(s):
	case p == api.ServerPoolPersistenceCookie:
		more := ""
		if s.Mode == "https" {
			more = " secure"
		}
		if pool.PersistenceMinutes != nil {
			more += fmt.Sprintf(" maxidle %dm", minutes)
		}
		if several(pool) {
			more += " dynamic\n    dynamic-cookie-key " + VisitorService(s.Name)
		}
		h.line("    cookie %s insert indirect nocache httponly%s", cmp.Or(name, "kvguard-"+strings.NewReplacer("/", "-", ":", "-").Replace(s.Name)), more)
	case p == api.ServerPoolPersistenceHeader:
		table("string len 128")
		h.line("    stick on req.hdr(%s)", name)
	case p == api.ServerPoolPersistenceApplicationCookie:
		table("string len 128")
		h.line("    stick store-response res.cook(%[1]s)\n    stick match req.cook(%[1]s)", name)
	}
}

// waiting writes how long to wait for what, and when to try again.
func (h *proxyConf) waiting(pool api.ServerPool, web bool) {
	for _, x := range []struct {
		name  string
		value *int
	}{{"connect", pool.ConnectTimeout}, {"queue", pool.QueueTimeout}, {"server", pool.ResponseTimeout}, {"tunnel", pool.IdleTimeout}, {"check", pool.HealthTimeout}} {
		if x.value != nil && (web || x.name != "server") {
			h.line("    timeout %s %ds", x.name, *x.value)
		}
	}
	h.line("    option redispatch 1")
	if pool.Retries != nil {
		h.line("    retries %d", *pool.Retries)
	}
	if web && model.Bool(pool.RetryRequests) {
		// Another try of anything else could order twice.
		h.line("    retry-on conn-failure empty-response junk-response response-timeout 502 503 504")
		h.line("    http-request disable-l7-retry if !{ method GET HEAD OPTIONS }")
	}
	if model.Bool(pool.AllBackups) {
		h.line("    option allbackups")
	}
}

func (h *proxyConf) health(s api.PublishedService, pool api.ServerPool, name string) {
	user := ""
	if u := model.Str(pool.HealthUser); u != "" {
		user = " user " + u
	}
	switch model.HealthOf(s) {
	case api.ServerPoolHealthTypeHttp:
		method := "GET"
		if m := pool.HealthMethod; m != nil && *m != "" {
			method = string(*m)
		}
		h.line("    option httpchk")
		h.line("    http-check send meth %s uri %s ver HTTP/1.1 hdr Host %s hdr User-Agent kuvryn-guard", method, model.Str(pool.HealthPath), cmp.Or(model.Str(pool.HealthHost), name, "localhost"))
		h.line("    http-check expect status %s", cmp.Or(model.Str(pool.HealthStatus), "200-399"))
		if t := model.Str(pool.HealthText); t != "" {
			h.line("    http-check expect string %s", quotedWord(t))
		}
	case api.ServerPoolHealthTypeTls:
		h.line("    option tcp-check\n    tcp-check connect ssl")
	case api.ServerPoolHealthTypeSmtp:
		h.line("    option smtpchk EHLO kuvryn-guard")
	case api.ServerPoolHealthTypeMysql:
		h.line("    option mysql-check%s", user)
	case api.ServerPoolHealthTypePostgresql:
		h.line("    option pgsql-check%s", user)
	case api.ServerPoolHealthTypeRedis:
		h.line("    option redis-check")
	case api.ServerPoolHealthTypeLdap:
		h.line("    option ldap-check")
	}
}

// serverOptions are those that all servers of the pool have in common.
func (h *proxyConf) serverOptions(s api.PublishedService, pool api.ServerPool) string {
	out := ""
	add := func(format string, args ...any) { out += " " + fmt.Sprintf(format, args...) }
	if kind := model.HealthOf(s); kind != api.ServerPoolHealthTypeNone {
		every := cmp.Or(model.Int(pool.HealthSeconds), 5)
		add("check inter %ds fall %d rise %d", every, cmp.Or(model.Int(pool.HealthFall), 3), cmp.Or(model.Int(pool.HealthRise), 2))
		if pool.HealthPort != nil {
			add("port %d", *pool.HealthPort)
		}
		if model.Bool(pool.PassiveChecks) {
			layer := "layer4"
			if model.Web(s) {
				layer = "layer7"
			}
			add("observe %s error-limit 10 on-error mark-down", layer)
		}
		if model.Bool(pool.CloseWhenDown) {
			add("on-marked-down shutdown-sessions")
		}
		if kind == api.ServerPoolHealthTypeTls && !model.Encrypts(pool) {
			// The check looks at whether it speaks, not at who it is.
			add("verify none")
		}
	}
	if pool.AgentPort != nil {
		add("agent-check agent-port %d agent-inter %ds", *pool.AgentPort, cmp.Or(model.Int(pool.HealthSeconds), 5))
	}
	if pool.SlowStart != nil {
		add("slowstart %ds", *pool.SlowStart)
	}
	if p := pool.ProxyProtocol; p != nil && *p != "" {
		word := "send-proxy"
		if *p == api.ServerPoolProxyProtocolV2 {
			word = "send-proxy-v2"
		}
		add("%s", word)
		if model.HealthOf(s) != api.ServerPoolHealthTypeNone && pool.HealthPort == nil {
			add("check-send-proxy")
		}
	}
	if model.Web(s) && model.Bool(pool.Http2) {
		if model.Encrypts(pool) {
			add("alpn h2,http/1.1")
		} else {
			add("proto h2")
		}
	}
	return out
}

// serverTLS returns what a server needs for encryption.
func (h *proxyConf) serverTLS(s api.PublishedService, pool api.ServerPool, checkName string) func(target) string {
	if !model.Encrypts(pool) {
		return func(target) string { return "" }
	}
	start := " ssl verify none"
	if *pool.ServerTls == api.ServerPoolServerTlsVerify {
		ca := "/etc/ssl/certs/ca-certificates.crt"
		if text, err := model.Authorities(model.Str(pool.ServerAuthority)); err == nil {
			ca = h.fileOf("authority", text, ".pem")
		}
		start = " ssl verify required ca-file " + ca
	}
	if c := h.certs[model.Str(pool.ClientCertificate)]; c != "" {
		start += " crt " + c
	}
	return func(t target) string {
		sni, check := "ssl_fc_sni", checkName
		if model.Web(s) {
			sni = "req.hdr(host),field(1,:)"
		}
		if t.host != "" {
			sni, check = "str("+t.host+")", t.host
		}
		if n := model.Str(pool.ServerName); n != "" {
			sni, check = "str("+n+")", n
		}
		out := start + " sni " + sni
		if check != "" {
			out += " check-sni " + check
		}
		return out
	}
}

// EntryOf finds the server of a pool behind a name in HAProxy, which adds the
// address or a number when an entry stands for several servers.
func EntryOf(servers []api.PublishedServer, name string) string {
	found := ""
	for _, x := range servers {
		rest, ok := strings.CutPrefix(name, x.Name)
		if !ok || len(x.Name) <= len(found) {
			continue
		}
		number := strings.TrimPrefix(rest, "-")
		_, err := strconv.Atoi(number)
		if rest == "" || rest != number && (err == nil || strings.ContainsAny(number, ".:")) {
			found = x.Name
		}
	}
	return found
}
