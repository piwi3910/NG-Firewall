package render

import (
	"crypto/sha256"
	"encoding/hex"
	urlpath "path"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// VisitorFile says for each visitor who signed in which published services
	// are open. A line has VisitorKey, a space, the end as a Unix time, a | and
	// the user, written for a URL. The proxy reads it when it starts. Changes
	// after that go to it through ProxySocket.
	VisitorFile = "/var/lib/kvguard/visitors.map"
	// VisitorCookie has the token of a visitor. With this prefix, browsers only
	// take it from the very host, over https.
	VisitorCookie = "__Host-ngfw-visitor"
	// VisitorHeader tells the servers who the visitor is.
	VisitorHeader = "X-Forwarded-User"
	// VisitorAddress tells the sign-in page where a request comes from.
	VisitorAddress = "X-Real-IP"

	visitorBackend = "visitors"
)

// VisitorKey is the name of an entry in VisitorFile. The hash is the SHA-256 of
// the token as lower-case hexadecimal digits.
func VisitorKey(service, hash string) string { return service + ":" + hash }

// VisitorService stands for a published service in addresses that visitors see.
// They don't need to know its name.
func VisitorService(name string) string {
	h := sha256.Sum256([]byte(name))
	return hex.EncodeToString(h[:6])
}

// noVisitors removes what a client says about who it is. Some servers read a _
// in the name of a header as a -.
func (h *proxyConf) noVisitors() {
	h.line("    http-request del-header ^x[-_]forwarded[-_]user$ -m reg")
	// Browsers send the cookie of the web interface to every port of its host
	// name, and a website could use it to manage the firewall.
	h.line(`    http-request replace-header Cookie (.*;\ *|)%s=[^;]*(;\ *|$)(.*) \1\3`, WebCookie)
	h.line("    http-request del-header Cookie if { req.hdr(cookie) -m len 0 }")
	if len(model.ForVisitors(h.c)) == 0 {
		return
	}
	// A server that gets the cookie could use it to reach others in the name of
	// the visitor. Browsers send it to every port of a host.
	h.line("    http-request set-var(txn.visitor) req.cook(%s)", VisitorCookie)
	h.line(`    http-request replace-header Cookie (.*;\ *|)%s=[^;]*(;\ *|$)(.*) \1\3`, VisitorCookie)
	h.line("    http-request del-header Cookie if { req.hdr(cookie) -m len 0 }")
}

// asksVisitors reports whether somebody has to sign in on this listener.
func asksVisitors(l model.Listener) bool {
	for _, s := range l.Services {
		if model.AsksVisitors(s) {
			return true
		}
	}
	return false
}

// askVisitors lets only those through who signed in, for the services that want
// it. The proxy decides this by itself, so it costs no time and goes on while
// kvguardd starts again.
func (h *proxyConf) askVisitors(l model.Listener) {
	if !asksVisitors(l) {
		return
	}
	var on []api.PublishedService
	for _, s := range l.Services {
		if model.AsksVisitors(s) {
			on = append(on, s)
		}
	}
	h.line("    acl asks var(txn.svc) -m str %s", names(on))
	h.line("    http-request set-var(txn.hash) var(txn.visitor),sha2(256),hex,lower if asks { var(txn.visitor) -m found }")
	h.line("    http-request set-var(txn.pass) var(txn.svc),concat(:,txn.hash),map_str(%s) if { var(txn.hash) -m found }", VisitorFile)
	h.line("    http-request set-var(txn.now) date")
	h.line("    http-request set-var(txn.user) var(txn.pass),field(2,|),url_dec if { var(txn.pass),field(1,|),sub(txn.now) -m int gt 0 }")
	h.line("    http-request set-header %s %%[var(txn.user)] if { var(txn.user) -m found }", VisitorHeader)
	for _, s := range on {
		for _, p := range model.List(s.SignIn.OpenPaths) {
			h.line("    http-request set-var(txn.open) bool(true) if { var(txn.svc) -m str %s } { var(txn.path),concat(/) -m beg %s/ }", s.Name, cleaned(p))
		}
	}
	const need = "asks !visitors !{ var(txn.user) -m found } !{ var(txn.open) -m bool }"
	// Only a page that somebody opens can be replaced by another one.
	for _, s := range on {
		h.line("    http-request redirect location %ssign-in?for=%s&to=%%[pathq,url_enc(query)] code 302 if %s { var(txn.svc) -m str %s } { method GET } { req.hdr(accept) -m sub text/html }", model.VisitorPath, VisitorService(s.Name), need, s.Name)
	}
	h.line(`    http-request return status 401 content-type text/plain string "Sign in first. Open this address in a browser." if %s`, need)
}

// visitorPage passes requests for the sign-in page to kvguardd.
func (h *proxyConf) visitorPage() {
	if len(model.ForVisitors(h.c)) == 0 {
		return
	}
	h.line("\nbackend %s\n    mode http", visitorBackend)
	h.line("    http-request set-header %s %%[src]", VisitorAddress)
	h.line("    http-request set-header Cookie \"%s=%%[var(txn.visitor)]; %%[req.hdr(cookie)]\" if { var(txn.visitor) -m found }", VisitorCookie)
	h.line("    server firewall 127.0.0.1:%d", model.VisitorPort)
}

// cleaned writes a path of the configuration the way that requests are compared.
func cleaned(p string) string {
	return strings.TrimRight(urlpath.Clean("/"+p), "/")
}
