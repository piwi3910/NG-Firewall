package model

import (
	"crypto/x509"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// ProxyPeerPort is where the proxy gives its next process what it remembers.
const ProxyPeerPort = 28069

// WithPool gives a published service the servers of a pool, and how it shares the work.
func WithPool(s api.PublishedService, pool api.ServerPool) api.PublishedService {
	s.Servers, s.Sticky, s.HealthPath, s.HealthSeconds = pool.Servers, pool.Sticky, pool.HealthPath, pool.HealthSeconds
	s.ServerTls, s.Balance = nil, nil
	if pool.ServerTls != nil {
		s.ServerTls = ptr(api.PublishedServiceServerTls(*pool.ServerTls))
	}
	if pool.Balance != nil {
		s.Balance = ptr(api.PublishedServiceBalance(*pool.Balance))
	}
	s.Pool = &pool
	return s
}

// PoolOf returns the servers of a published service with all settings about them.
// What the service says itself counts.
func PoolOf(s api.PublishedService) api.ServerPool {
	pool := api.ServerPool{Name: s.Name}
	if s.Pool != nil {
		pool = *s.Pool
	}
	pool.Servers, pool.Sticky, pool.HealthPath, pool.HealthSeconds = s.Servers, s.Sticky, s.HealthPath, s.HealthSeconds
	pool.ServerTls, pool.Balance = nil, nil
	if s.ServerTls != nil {
		pool.ServerTls = ptr(api.ServerPoolServerTls(*s.ServerTls))
	}
	if s.Balance != nil {
		pool.Balance = ptr(api.ServerPoolBalance(*s.Balance))
	}
	return pool
}

// PersistenceOf says how a pool keeps a visitor on one server, or nothing.
func PersistenceOf(s api.ServerPool) api.ServerPoolPersistence {
	if s.Persistence != nil && *s.Persistence != "" {
		return *s.Persistence
	}
	if Bool(s.Sticky) {
		return api.ServerPoolPersistenceCookie
	}
	return ""
}

// HealthOf says how the servers of a service are checked. A path alone is a check
// of a website, and has no meaning for other services.
func HealthOf(s api.PublishedService) api.ServerPoolHealthType {
	// The portal is one service of ours, without another to send people to. A check would
	// only keep them out for seconds after it starts again.
	if s.Name == PortalService {
		return api.ServerPoolHealthTypeNone
	}
	pool := PoolOf(s)
	h := healthOf(pool)
	if h == "" && Str(pool.HealthPath) != "" && Web(s) {
		h = api.ServerPoolHealthTypeHttp
	}
	if h == "" {
		h = api.ServerPoolHealthTypeTcp
	}
	return h
}

// healthOf is the check that somebody chose, or nothing.
func healthOf(s api.ServerPool) api.ServerPoolHealthType {
	if s.HealthType == nil {
		return ""
	}
	return *s.HealthType
}

// Web reports whether the firewall looks at each request of a service.
func Web(s api.PublishedService) bool { return s.Mode == "https" || s.Mode == "http" }

// Encrypts reports whether the firewall encrypts the traffic to the servers of a pool.
func Encrypts(s api.ServerPool) bool {
	return s.ServerTls != nil && (*s.ServerTls == api.ServerPoolServerTlsVerify || *s.ServerTls == api.ServerPoolServerTlsNoVerify)
}

// tokenRE is for names of headers, cookies and parameters, and users of a check.
var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
var statusRE = regexp.MustCompile(`^[1-5][0-9][0-9](-[1-5][0-9][0-9])?(,[1-5][0-9][0-9](-[1-5][0-9][0-9])?)*$`)

// plain reports whether text has no control characters, which could end a line.
func plain(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f || r == 0xfffd })
}

func between(v *checker, n *int, low, high int, path []string) {
	if n != nil && (*n < low || *n > high) {
		v.add(path, "Use a number from %d to %d", low, high)
	}
}

// poolSettings checks what does not depend on who uses the pool.
func (v *checker) poolSettings(s api.ServerPool, p func(...string) []string) {
	for _, x := range []struct {
		field     string
		value     *int
		low, high int
	}{
		{"persistenceMinutes", s.PersistenceMinutes, 1, 43200},
		{"healthPort", s.HealthPort, 1, 65535}, {"healthTimeout", s.HealthTimeout, 1, 300}, {"healthFall", s.HealthFall, 1, 100}, {"healthRise", s.HealthRise, 1, 100},
		{"agentPort", s.AgentPort, 1, 65535}, {"slowStart", s.SlowStart, 1, 3600},
		{"connectTimeout", s.ConnectTimeout, 1, 300}, {"responseTimeout", s.ResponseTimeout, 1, 86400}, {"idleTimeout", s.IdleTimeout, 1, 604800}, {"queueTimeout", s.QueueTimeout, 1, 3600},
		{"retries", s.Retries, 0, 100},
	} {
		between(v, x.value, x.low, x.high, p(x.field))
	}
	by := api.ServerPoolBalance("")
	if s.Balance != nil {
		by = *s.Balance
	}
	switch name := Str(s.BalanceBy); {
	case by == api.ServerPoolBalanceParameter || by == api.ServerPoolBalanceHeader:
		if !tokenRE.MatchString(name) {
			v.add(p("balanceBy"), "Enter the name of the %s, with letters, digits, dots, dashes and underscores", by)
		}
	case name != "":
		v.add(p("balanceBy"), "Only the algorithms parameter and header have a name")
	}
	if by == api.ServerPoolBalanceFirst && s.Kubernetes != nil {
		v.add(p("balance"), "The algorithm first needs max-connections for each server, which those of a Kubernetes service or container do not have")
	} else if by == api.ServerPoolBalanceFirst && slices.ContainsFunc(s.Servers, func(x api.PublishedServer) bool {
		return x.MaxConnections == nil && !Bool(x.Backup) && !Bool(x.Disabled)
	}) {
		v.add(p("balance"), "The algorithm first needs max-connections for each server, because it only goes to the next one when a server is full")
	}

	if x := s.Persistence; x != nil && *x != "" && !x.Valid() {
		v.add(p("persistence"), "%q is not a way to keep a visitor on one server", *x)
	} else if x != nil && *x != "" && *x != api.ServerPoolPersistenceCookie && Bool(s.Sticky) {
		v.add(p("persistence"), "Sticky already means a cookie of the firewall. Turn it off to use %s", *x)
	}
	keeps := PersistenceOf(s)
	switch name := Str(s.PersistenceName); {
	case name != "" && (keeps == "" || keeps == api.ServerPoolPersistenceSource):
		v.add(p("persistenceName"), "Only persistence by a header or cookie has a name")
	case name != "" && !tokenRE.MatchString(name):
		v.add(p("persistenceName"), "%q is not the name of a header or cookie", name)
	case name == "" && (keeps == api.ServerPoolPersistenceHeader || keeps == api.ServerPoolPersistenceApplicationCookie):
		v.add(p("persistenceName"), "Enter the name of the header or cookie")
	}
	if s.PersistenceMinutes != nil && keeps == "" {
		v.add(p("persistenceMinutes"), "Choose how to keep a visitor on one server first")
	}

	kind := healthOf(s)
	if kind != "" && !kind.Valid() {
		v.add(p("healthType"), "%q is not a health check", kind)
	}
	http := kind == api.ServerPoolHealthTypeHttp || kind == "" && Str(s.HealthPath) != ""
	if kind == api.ServerPoolHealthTypeHttp && Str(s.HealthPath) == "" {
		v.add(p("healthPath"), "Enter the path that the http check asks for, such as /")
	}
	if kind != "" && kind != api.ServerPoolHealthTypeHttp && Str(s.HealthPath) != "" {
		v.add(p("healthPath"), "Only the http check has a path")
	}
	if !http {
		for f, set := range map[string]bool{"healthMethod": s.HealthMethod != nil && *s.HealthMethod != "", "healthHost": Str(s.HealthHost) != "", "healthStatus": Str(s.HealthStatus) != "", "healthText": Str(s.HealthText) != ""} {
			if set {
				v.add(p(f), "Only the http check has this setting. It needs a path")
			}
		}
	}
	if m := s.HealthMethod; m != nil && *m != "" && !m.Valid() {
		v.add(p("healthMethod"), "%q is not a method for a check", *m)
	}
	if h := Str(s.HealthHost); h != "" && !HostName(h) {
		v.add(p("healthHost"), "%q is not a host name", h)
	}
	if x := Str(s.HealthStatus); x != "" && !statuses(x) {
		v.add(p("healthStatus"), "%q is not a list of answers, such as 200-299,401", x)
	}
	if x := Str(s.HealthText); len(x) > 200 || !plain(x) {
		v.add(p("healthText"), "Use up to 200 characters in one line")
	} else if x != "" && s.HealthMethod != nil && *s.HealthMethod == api.ServerPoolHealthMethodHEAD {
		v.add(p("healthText"), "The answer to HEAD has no text. Use the method GET")
	}
	if u := Str(s.HealthUser); u != "" && kind != api.ServerPoolHealthTypeMysql && kind != api.ServerPoolHealthTypePostgresql {
		v.add(p("healthUser"), "Only the mysql and postgresql checks have a user")
	} else if u != "" && !tokenRE.MatchString(u) {
		v.add(p("healthUser"), "Use up to 64 letters, digits, dots, dashes and underscores")
	} else if u == "" && kind == api.ServerPoolHealthTypePostgresql {
		v.add(p("healthUser"), "PostgreSQL only answers a check that names a user. It needs no password or rights")
	}
	if kind == api.ServerPoolHealthTypeNone {
		for f, set := range map[string]bool{"healthPort": s.HealthPort != nil, "passiveChecks": Bool(s.PassiveChecks), "slowStart": s.SlowStart != nil, "closeWhenDown": Bool(s.CloseWhenDown)} {
			if set {
				v.add(p(f), "This needs a health check")
			}
		}
	}

	secure := Encrypts(s)
	for f, set := range map[string]bool{"serverName": Str(s.ServerName) != "", "serverAuthority": Str(s.ServerAuthority) != "", "clientCertificate": Str(s.ClientCertificate) != ""} {
		if set && !secure {
			v.add(p(f), "This needs encryption to the servers, see server-tls")
		}
	}
	if n := Str(s.ServerName); n != "" && !HostName(n) {
		v.add(p("serverName"), "%q is not a host name", n)
	}
	if a := Str(s.ServerAuthority); a != "" {
		if _, err := Authorities(a); err != nil {
			v.add(p("serverAuthority"), "%s", err)
		}
		if secure && *s.ServerTls != api.ServerPoolServerTlsVerify {
			v.add(p("serverAuthority"), "With no-verify, nobody looks at the certificate of a server. Use verify")
		}
	}
	if n := Str(s.ClientCertificate); n != "" {
		ref(v, byName(Items(v.c.Certificates), func(x api.Certificate) string { return x.Name }), "certificate", n, p("clientCertificate"))
	}
	if x := s.ProxyProtocol; x != nil && *x != "" && !x.Valid() {
		v.add(p("proxyProtocol"), "Use v1 or v2")
	}
	if len(Str(s.ErrorPage)) > 16000 {
		v.add(p("errorPage"), "The page can have up to 16000 bytes. Load pictures from elsewhere")
	}
}

func statuses(s string) bool {
	if !statusRE.MatchString(s) {
		return false
	}
	for _, x := range strings.Split(s, ",") {
		if from, to, ok := strings.Cut(x, "-"); ok {
			a, _ := strconv.Atoi(from)
			if b, _ := strconv.Atoi(to); a > b {
				return false
			}
		}
	}
	return true
}

// poolFor checks what only some kinds of services can have.
func (v *checker) poolFor(s api.PublishedService, p func(...string) []string) {
	pool := PoolOf(s)
	if b := pool.Balance; b != nil && !Web(s) && slices.Contains([]api.ServerPoolBalance{api.ServerPoolBalancePath, api.ServerPoolBalanceParameter, api.ServerPoolBalanceHeader}, *b) {
		v.add(p("balance"), "Only https and http services have requests to choose a server by. Use another algorithm")
	}
	if Web(s) {
		return
	}
	keeps := PersistenceOf(pool)
	for f, set := range map[string]bool{
		"persistence": !Bool(pool.Sticky) && keeps != "" && keeps != api.ServerPoolPersistenceSource, "http2": Bool(pool.Http2), "retryRequests": Bool(pool.RetryRequests),
		"errorPage": Str(pool.ErrorPage) != "", "responseTimeout": pool.ResponseTimeout != nil,
	} {
		if set {
			v.add(p("pool", f), "Only https and http services have this setting")
		}
	}
}

// Authorities reads the certificates of authorities as PEM text, also when its
// line breaks were lost on the way, and writes them without anything else.
func Authorities(s string) (string, error) {
	var ders [][]byte
	for _, b := range blocks(s) {
		if b.Type != "CERTIFICATE" {
			return "", errors.New("only certificates belong here, and no keys")
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return "", errors.New("one of the certificates is damaged")
		}
		ders = append(ders, b.Bytes)
	}
	if len(ders) == 0 {
		return "", errors.New("enter the certificate as text that starts with -----BEGIN CERTIFICATE-----")
	}
	return certPEM(ders...), nil
}
