package render

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// said is what a test server tells about a request.
type said struct {
	Server, Method, Path, Host string
	Headers                    http.Header
}

// echo is a server that says what it got. Its answer depends on the path as well.
func echo(t *testing.T, name string) api.ServerPool {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/go", "/v1/go":
			w.Header().Set("Location", r.URL.Query().Get("to"))
			w.Header().Set("Set-Cookie", "a=b; Path=/; HttpOnly")
			w.WriteHeader(http.StatusFound)
			return
		case "/cached":
			w.Header().Set("Cache-Control", "public, max-age=60")
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, time.Now().UnixNano())
			return
		}
		w.Header().Set("Server", "secret")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(said{name, r.Method, r.URL.RequestURI(), r.Host, r.Header})
	}))
	t.Cleanup(s.Close)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	var n int
	fmt.Sscan(port, &n)
	return api.ServerPool{Name: name, Servers: []api.PublishedServer{{Name: "one", Address: "127.0.0.1", Port: n}}}
}

// site is a configuration where policies use these reverse proxies on port 443, or
// on port 80 without encryption.
func site(pools []api.ServerPool, proxies ...api.ReverseProxy) model.Config {
	c := publishing()
	c.PublishedServices = nil
	c.Certificates = &[]api.Certificate{{Name: "web", Domains: []string{"example.com", "*.example.com"}, Challenge: "self-signed"}, {Name: "net", Domains: []string{"example.net"}, Challenge: "self-signed"}}
	c.Addresses = []api.Address{{Name: "local", Type: "static", Values: &[]string{"127.0.0.0/8"}}, {Name: "office", Type: "static", Values: &[]string{"198.51.100.0/24"}}}
	c.Services = []api.Service{{Name: "https", Protocol: "tcp", Ports: &[]string{"443"}}, {Name: "http", Protocol: "tcp", Ports: &[]string{"80"}}}
	c.ServerPools, c.ReverseProxies = &pools, &proxies
	for _, r := range proxies {
		service := "https"
		if r.Mode != nil && *r.Mode == "http" {
			service = "http"
		}
		c.Policies = append(c.Policies, api.Policy{Name: r.Name, From: "outside", Action: "allow", Services: &[]string{service}, SendTo: &api.SendTo{ReverseProxy: model.Ptr(r.Name)}})
	}
	return c
}

var local = objects.Contents{"local": {ipset.FromPrefix(prefix("127.0.0.0/8"))}, "office": {ipset.FromPrefix(prefix("198.51.100.0/24"))}}

// running starts HAProxy with c and returns how to reach a port of the firewall.
func running(t *testing.T, c model.Config) func(port int) string {
	t.Helper()
	if _, err := exec.LookPath("haproxy"); err != nil {
		t.Skip("haproxy is not installed")
	}
	if p := model.Validate(c); slices.ContainsFunc(p, func(p api.Problem) bool { return p.Path[0] == "reverseProxies" || p.Path[0] == "policies" }) {
		t.Fatalf("problems: %+v", p)
	}
	c = model.Effective(c)
	r := Rendered{Files: map[string]File{}}
	proxy(&r, c, local)
	dir := t.TempDir()
	if err := certs.New(dir, nil, nil).Prepare(c); err != nil {
		t.Fatal(err)
	}
	move := strings.NewReplacer(GeneratedDir, dir, CertificateDir, dir, ProxySocket, filepath.Join(dir, "s"), "\n    user haproxy", "", "\n    group haproxy", "", "\n    chroot /var/lib/haproxy", "", "maxconn 10000", "maxconn 500")
	// Not every machine that builds this has IPv6.
	six := regexp.MustCompile(`$^`)
	if x, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		six = regexp.MustCompile(`(?m)^    bind (quic6@)?:::.*\n`)
	} else {
		x.Close()
	}
	for path, f := range r.Files {
		if err := os.WriteFile(move.Replace(path), []byte(six.ReplaceAllString(move.Replace(f.Content), "")), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	cmd := exec.Command("haproxy", "-db", "-f", filepath.Join(dir, "haproxy.cfg"))
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(out.String())
		}
	})
	at := func(port int) string {
		for _, l := range model.Listeners(c) {
			if l.Port == port {
				return fmt.Sprintf("127.0.0.1:%d", l.Local)
			}
		}
		t.Fatalf("nothing listens on port %d", port)
		return ""
	}
	for range 100 {
		if x, err := net.Dial("tcp", at(model.Listeners(c)[0].Port)); err == nil {
			x.Close()
			return at
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("haproxy does not start")
	return nil
}

type answer struct {
	*http.Response
	said
	body string
}

// visit sends a request. target has the scheme and the name, and the connection
// goes to address. change can be nil.
func visit(t *testing.T, address, method, target string, conf *tls.Config, change func(*http.Request)) answer {
	t.Helper()
	if conf == nil {
		conf = &tls.Config{}
	}
	conf = conf.Clone()
	conf.InsecureSkipVerify = true
	tr := &http.Transport{TLSClientConfig: conf, ForceAttemptHTTP2: true, DisableCompression: true, DialContext: (&redialer{address}).DialContext}
	defer tr.CloseIdleConnections()
	r, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(r)
	}
	a, err := tr.RoundTrip(r)
	if err != nil {
		return answer{Response: &http.Response{Status: err.Error()}}
	}
	defer a.Body.Close()
	b, _ := io.ReadAll(a.Body)
	out := answer{Response: a, body: string(b)}
	_ = json.Unmarshal(b, &out.said)
	return out
}

func ptr[T any](v T) *T { return &v }

func TestRoutesOfAWebsite(t *testing.T) {
	old, next := echo(t, "old"), echo(t, "next")
	respond, redirect := api.ProxyRouteActionRespond, api.ProxyRouteActionRedirect
	exact, regex := api.ProxyRouteMatchExact, api.ProxyRouteMatchRegex
	at := running(t, site([]api.ServerPool{old, next}, api.ReverseProxy{Name: "shop", Pool: "old", HostNames: &[]string{"shop.example.com", "old.example.com", "example.net"}, Routes: &[]api.ProxyRoute{
		{Name: "off", Disabled: ptr(true), Action: &respond, Status: ptr(500)},
		{Name: "moved", HostNames: &[]string{"old.example.com"}, Action: &redirect, Location: ptr("https://shop.example.com{uri}"), Status: ptr(301)},
		{Name: "api", Path: ptr("/api"), Pool: ptr("next"), Rewrite: ptr("/")},
		{Name: "app", Path: ptr("/a@b"), Pool: ptr("next"), Rewrite: ptr("/a@b/v2"), HostHeader: ptr("inside.lan")},
		{Name: "user", Path: ptr("^/user/([0-9]+)$"), Match: &regex, Rewrite: ptr(`/u/\1/100%25`)},
		{Name: "one", Path: ptr("/one"), Match: &exact, Pool: ptr("next"), Rewrite: ptr("/1")},
		{Name: "beta", Headers: &[]api.ProxyMatch{{Name: "X-Version", Value: ptr("2.*")}, {Name: "X-There"}}, Pool: ptr("next")},
		{Name: "query", Query: &[]api.ProxyMatch{{Name: "v", Value: ptr("}")}}, Methods: &[]string{"GET", "POST"}, Pool: ptr("next")},
		{Name: "office", Path: ptr("/office"), Sources: &[]string{"office"}, Pool: ptr("next")},
		{Name: "here", Path: ptr("/office"), Sources: &[]string{"local"}, Action: &respond, Status: ptr(503), Text: ptr("<b>\"$HOME\" 5% \\ off\n</b>"), ContentType: ptr("text/html")},
		{Name: "long", Path: ptr("/long"), Action: &respond, Text: ptr(strings.Repeat("x", 8000))},
		{Name: "empty", Path: ptr("/empty"), Action: &respond, Status: ptr(204)},
	}}))(443)
	get := func(target string, h ...string) answer {
		return visit(t, at, "GET", target, nil, func(r *http.Request) {
			for i := 0; i < len(h); i += 2 {
				r.Header.Set(h[i], h[i+1])
			}
		})
	}
	for _, x := range []struct{ target, server, path string }{
		{"/", "old", "/"}, {"/api", "next", "/"}, {"/api/", "next", "/"}, {"/api/x%20y/z?q=1", "next", "/x%20y/z?q=1"}, {"//api//x", "next", "/x"}, {"/apis", "old", "/apis"},
		{"/a@b", "next", "/a@b/v2"}, {"/a%40b/c", "next", "/a@b/v2/c"}, {"/user/12?z", "old", "/u/12/100%25?z"}, {"/user/x", "old", "/user/x"},
		{"/one", "next", "/1"}, {"/one/two", "old", "/one/two"}, {"/?v=}", "next", "/?v=}"}, {"/?v=1", "old", "/?v=1"},
	} {
		if a := get("https://shop.example.com" + x.target); a.Server != x.server || a.said.Path != x.path {
			t.Errorf("%s went to %q as %q (%s), want %s as %s", x.target, a.Server, a.said.Path, a.Status, x.server, x.path)
		}
	}
	if a := get("https://shop.example.com/%61pi/x"); a.StatusCode != 400 {
		t.Errorf("a path that cannot be rewritten: %s", a.Status)
	}
	if a := get("https://shop.example.com/", "X-Version", "2.1", "X-There", "1"); a.Server != "next" {
		t.Errorf("headers that fit: %s", a.Server)
	}
	if a := get("https://shop.example.com/", "X-Version", "2.1"); a.Server != "old" {
		t.Errorf("only one of two headers: %s", a.Server)
	}
	if a := visit(t, at, "PUT", "https://shop.example.com/?v=}", nil, nil); a.Server != "old" {
		t.Errorf("another method: %s", a.Server)
	}
	if a := get("https://old.example.com/a?b=c"); a.StatusCode != 301 || a.Header.Get("Location") != "https://shop.example.com/a?b=c" {
		t.Errorf("redirect: %s %v", a.Status, a.Header)
	}
	if a := get("https://shop.example.com/office"); a.StatusCode != 503 || a.body != "<b>\"$HOME\" 5% \\ off\n</b>" || a.Header.Get("Content-Type") != "text/html" {
		t.Errorf("answer: %s %v %q", a.Status, a.Header, a.body)
	}
	if a := get("https://shop.example.com/long"); len(a.body) != 8000 {
		t.Errorf("long answer: %s %d", a.Status, len(a.body))
	}
	if a := get("https://shop.example.com/empty"); a.StatusCode != 204 {
		t.Errorf("empty answer: %s", a.Status)
	}
	if a := get("https://shop.example.com/a@b/x"); a.Host != "inside.lan" || a.Headers.Get("X-Forwarded-Host") != "shop.example.com" || a.Headers.Get("X-Forwarded-Prefix") != "/a@b" {
		t.Errorf("host name for the servers: %+v", a.said)
	}
	// Servers lead browsers to paths that only they know.
	for to, want := range map[string]string{"/login": "/api/login", "/": "/api/", "http://shop.example.com:80/x?y": "/api/x?y", "https://else.example.org/x": "https://else.example.org/x", "//else.example.org/": "//else.example.org/", "/api/x": "/api/x", "x": "x"} {
		a := get("https://shop.example.com/api/go?to=" + strings.ReplaceAll(to, "?", "%3F"))
		if a.Header.Get("Location") != want || a.Header.Get("Set-Cookie") != "a=b; Path=/api/; HttpOnly" {
			t.Errorf("%s became %v", to, a.Header)
		}
	}
	// The certificate follows from the host name.
	if a := get("https://example.net/"); a.TLS == nil || a.TLS.PeerCertificates[0].DNSNames[0] != "example.net" {
		t.Errorf("certificate: %+v", a)
	}
}

func TestHeadersLimitsAndCache(t *testing.T) {
	web, slow := echo(t, "web"), echo(t, "slow")
	at := running(t, site([]api.ServerPool{web, slow},
		api.ReverseProxy{Name: "shop", Pool: "web", HostNames: &[]string{"shop.example.com"}, HostHeader: ptr("inside.lan"), Http3: ptr(true),
			RequestHeaders:  &[]api.ProxyHeader{{Name: "X-Who", Value: ptr(`{client} "{scheme}" 5% {uri}`)}, {Name: "Cookie"}},
			ResponseHeaders: &[]api.ProxyHeader{{Name: "Server"}, {Name: "X-Frame-Options", Value: ptr("DENY")}, {Name: "X-Path", Value: ptr("{path}")}},
			SecurityHeaders: ptr(true), Compression: ptr(true), CacheMegabytes: ptr(4), CacheSeconds: ptr(30),
			Tls:            &api.ProxyTls{HstsDays: ptr(365), HstsSubdomains: ptr(true), HstsPreload: ptr(true)},
			VisitorAddress: &api.ProxyVisitorAddress{From: ptr(api.ProxyVisitorAddressFromXForwardedFor), Trusted: &[]string{"local"}},
			Limits:         &api.ProxyLimits{BodyKilobytes: ptr(1)},
			Routes: &[]api.ProxyRoute{
				{Name: "login", Path: ptr("/login"), Limits: &api.ProxyLimits{Requests: ptr(2), Seconds: ptr(60), BodyKilobytes: ptr(4)}},
				{Name: "slow", Path: ptr("/slow"), Pool: ptr("slow"), Rewrite: ptr("/")},
			}},
		api.ReverseProxy{Name: "private", Pool: "web", HostNames: &[]string{"private.example.com"}, Accounts: &[]api.ProxyAccount{{Name: "me", Password: `p"a$s\ #%`}},
			VisitorAddress: &api.ProxyVisitorAddress{From: ptr(api.ProxyVisitorAddressFromCfConnectingIp), Trusted: &[]string{"office"}}},
	))(443)
	from := func(ip string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("X-Forwarded-For", "6.6.6.6, "+ip) }
	}
	a := visit(t, at, "GET", "https://shop.example.com/x?y=1", nil, func(r *http.Request) { from("203.0.113.9")(r); r.Header.Set("Cookie", "a=b") })
	if a.Host != "inside.lan" || a.Headers.Get("X-Who") != `203.0.113.9 "https" 5% /x?y=1` || a.Headers.Get("Cookie") != "" || a.Headers.Get("X-Forwarded-For") != "203.0.113.9" {
		t.Errorf("the server got %+v", a.said)
	}
	h := a.Header
	for k, want := range map[string]string{"Server": "", "X-Frame-Options": "DENY", "X-Path": "/x", "X-Content-Type-Options": "nosniff", "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload", "Alt-Svc": `h3=":443"; ma=86400`} {
		if h.Get(k) != want {
			t.Errorf("%s: %q, want %q", k, h.Get(k), want)
		}
	}
	if a := visit(t, at, "GET", "https://shop.example.com/go?to=http://inside.lan:8080/x", nil, nil); a.Header.Get("Location") != "/x" {
		t.Errorf("a name inside reaches visitors: %v", a.Header)
	}
	if a := visit(t, at, "GET", "https://shop.example.com/", nil, func(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip") }); a.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("not compressed: %v", a.Header)
	}
	first := visit(t, at, "GET", "https://shop.example.com/cached", nil, nil).body
	if again := visit(t, at, "GET", "https://shop.example.com/cached", nil, nil).body; first == "" || again != first {
		t.Errorf("not from the cache: %q, %q", first, again)
	}
	if other := visit(t, at, "GET", "https://shop.example.com/slow/cached", nil, nil).body; other == first || other == "" {
		t.Errorf("other servers: %q", other)
	}
	for i, want := range []int{200, 200, 429, 429} {
		if a := visit(t, at, "GET", "https://shop.example.com/login", nil, from("203.0.113.1")); a.StatusCode != want {
			t.Errorf("sign-in %d: %s", i, a.Status)
		}
	}
	if a := visit(t, at, "GET", "https://shop.example.com/login", nil, from("203.0.113.2")); a.StatusCode != 200 {
		t.Errorf("another visitor: %s", a.Status)
	}
	upload := func(path string, n int, known bool) int {
		return visit(t, at, "POST", "https://shop.example.com"+path, nil, func(r *http.Request) {
			r.Body = io.NopCloser(bytes.NewReader(make([]byte, n)))
			r.ContentLength = -1
			if known {
				r.ContentLength = int64(n)
			}
			from(fmt.Sprintf("203.0.113.%d", 10+n%7))(r)
		}).StatusCode
	}
	if a, b, c, d, e := upload("/", 1000, true), upload("/", 1100, true), upload("/", 10, false), upload("/login", 3000, true), upload("/login", 5000, true); a != 200 || b != 413 || c != 411 || d != 200 || e != 413 {
		t.Errorf("uploads: %d %d %d %d %d", a, b, c, d, e)
	}

	if a := visit(t, at, "GET", "https://private.example.com/", nil, nil); a.StatusCode != 401 || a.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("without a password: %s", a.Status)
	}
	a = visit(t, at, "GET", "https://private.example.com/", nil, func(r *http.Request) { r.SetBasicAuth("me", `p"a$s\ #%`); r.Header.Set("CF-Connecting-IP", "6.6.6.6") })
	if a.StatusCode != 200 || a.Headers.Get("X-Forwarded-User") != "me" || a.Headers.Get("Authorization") != "" || a.Headers.Get("X-Forwarded-For") != "127.0.0.1" {
		t.Errorf("with a password: %s %+v", a.Status, a.said)
	}
}

func TestFileTypesOfAWebsite(t *testing.T) {
	web := echo(t, "web")
	at := running(t, site([]api.ServerPool{web}, api.ReverseProxy{Name: "shop", Pool: "web", HostNames: &[]string{"shop.example.com"}, Limits: &api.ProxyLimits{BlockFileTypes: &[]string{"executables", "archives"}},
		Routes: &[]api.ProxyRoute{{Name: "docs", Path: ptr("/docs"), Limits: &api.ProxyLimits{BlockFileTypes: &[]string{"pdf"}}}}}))(443)
	for path, want := range map[string]int{"/a": 200, "/a.exe": 403, "/A.EXE?x=1": 403, "/a.exe.": 403, "/a%2Eexe": 403, "/b.tar.gz": 403, "/exe": 200, "/a.pdf": 200, "/docs/a.pdf": 403, "/a?f=b.exe": 200} {
		if a := visit(t, at, "GET", "https://shop.example.com"+path, nil, nil); a.StatusCode != want {
			t.Errorf("%s: %d", path, a.StatusCode)
		}
	}
}

func TestClientCertificates(t *testing.T) {
	web := echo(t, "web")
	authority := func(name string) (api.CertificateAuthority, tls.Certificate) {
		chain, key, err := model.NewAuthority(name, nil)
		if err != nil {
			t.Fatal(err)
		}
		a := api.CertificateAuthority{Name: name, Type: "own", Chain: &chain, Key: &key}
		by, err := model.Authority(a)
		if err != nil {
			t.Fatal(err)
		}
		file, err := model.ClientCertificate(by, "laptop", "secret12", 1)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := model.ReadPair(file, "secret12")
		if err != nil {
			t.Fatal(err)
		}
		return a, *pair
	}
	one, mine := authority("one")
	two, theirs := authority("two")
	required, optional, newest := api.ProxyTlsClientCertificatesRequired, api.ProxyTlsClientCertificatesOptional, api.ProxyTlsMinimumN13
	c := site([]api.ServerPool{web},
		api.ReverseProxy{Name: "open", Pool: "web", HostNames: &[]string{"open.example.com"}},
		api.ReverseProxy{Name: "admin", Pool: "web", HostNames: &[]string{"admin.example.com"}, Tls: &api.ProxyTls{ClientCertificates: &required, ClientAuthorities: &[]string{"one"}, Minimum: &newest},
			RequestHeaders: &[]api.ProxyHeader{{Name: "X-Device", Value: ptr("{certificate}")}}},
		api.ReverseProxy{Name: "other", Pool: "web", HostNames: &[]string{"other.example.com"}, Tls: &api.ProxyTls{ClientCertificates: &optional, ClientAuthorityCertificates: two.Chain}},
	)
	c.Authorities = &[]api.CertificateAuthority{one, two}
	at := running(t, c)(443)
	with := func(p tls.Certificate) *tls.Config {
		return &tls.Config{GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &p, nil }}
	}
	for _, x := range []struct {
		name string
		conf *tls.Config
		want int
	}{{"open", nil, 200}, {"admin", nil, 403}, {"admin", with(mine), 200}, {"admin", with(theirs), 0}, {"other", nil, 200}, {"other", with(theirs), 200}, {"other", with(mine), 0}} {
		a := visit(t, at, "GET", "https://"+x.name+".example.com/", x.conf, nil)
		if a.StatusCode != x.want {
			t.Errorf("%s: %s, want %d", x.name, a.Status, x.want)
		}
		if x.name == "admin" && x.want == 200 && a.Headers.Get("X-Device") != "laptop" {
			t.Errorf("the server does not learn the device: %+v", a.said)
		}
	}
	// A connection for one website must not open another one.
	if a := visit(t, at, "GET", "https://open.example.com/", with(mine), func(r *http.Request) { r.Host = "admin.example.com" }); a.StatusCode != 421 {
		t.Errorf("another name in the request: %s", a.Status)
	}
	// Nor a session that began there with the certificate of another authority.
	cache := tls.NewLRUClientSessionCache(8)
	conf := with(theirs)
	conf.ClientSessionCache, conf.ServerName = cache, "other.example.com"
	visit(t, at, "GET", "https://other.example.com/", conf, nil)
	resumed := &tls.Config{ClientSessionCache: sameSession{cache}, ServerName: "admin.example.com"}
	if a := visit(t, at, "GET", "https://admin.example.com/", resumed, nil); a.StatusCode == 200 {
		t.Error("a session of another website was taken")
	}
	old := &tls.Config{MaxVersion: tls.VersionTLS12}
	if a := visit(t, at, "GET", "https://open.example.com/", old, nil); a.StatusCode != 200 {
		t.Errorf("TLS 1.2: %s", a.Status)
	}
	if a := visit(t, at, "GET", "https://admin.example.com/", old, nil); a.StatusCode != 0 {
		t.Errorf("TLS 1.2 where 1.3 is needed: %s", a.Status)
	}
}

// sameSession offers the session with any website to all of them.
type sameSession struct{ tls.ClientSessionCache }

func (s sameSession) Get(string) (*tls.ClientSessionState, bool) {
	return s.ClientSessionCache.Get("other.example.com")
}

// Websites and servers that do the encryption themselves share a port by name.
func TestPassthroughSharesAPort(t *testing.T) {
	inner := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "its own encryption") }))
	defer inner.Close()
	var port int
	fmt.Sscan(regexp.MustCompile(`\d+$`).FindString(inner.Listener.Addr().String()), &port)
	pass := api.ReverseProxyModeTlsPassthrough
	c := site([]api.ServerPool{echo(t, "web"), {Name: "vault", Servers: []api.PublishedServer{{Name: "one", Address: "127.0.0.1", Port: port}}}},
		api.ReverseProxy{Name: "all", Pool: "web", HostNames: &[]string{"*.example.com"}},
		api.ReverseProxy{Name: "vault", Pool: "vault", Mode: &pass, HostNames: &[]string{"vault.example.com"}},
	)
	at := running(t, c)(443)
	if a := visit(t, at, "GET", "https://vault.example.com/", nil, nil); a.body != "its own encryption" || !slices.ContainsFunc(a.TLS.PeerCertificates, func(x *x509.Certificate) bool { return x.Equal(inner.Certificate()) }) {
		t.Errorf("passthrough: %s %q", a.Status, a.body)
	}
	if a := visit(t, at, "GET", "https://shop.example.com/", nil, nil); a.Server != "web" || a.Headers.Get("X-Forwarded-For") != "127.0.0.1" {
		t.Errorf("website: %s %+v", a.Status, a.said)
	}
	if a := visit(t, at, "GET", "https://other.example.org/", nil, nil); a.StatusCode != 0 {
		t.Errorf("an unknown name: %s", a.Status)
	}
}

// Requests keep their route on the way through the web firewall, and nobody can claim one.
func TestRoutesBehindTheWebFirewall(t *testing.T) {
	c := site([]api.ServerPool{echo(t, "old"), echo(t, "next")}, api.ReverseProxy{Name: "shop", Pool: "old", HostNames: &[]string{"shop.example.com"},
		RequestHeaders: &[]api.ProxyHeader{{Name: "X-Who", Value: ptr("{client}")}}, ResponseHeaders: &[]api.ProxyHeader{{Name: "X-Out", Value: ptr("1")}},
		Routes: &[]api.ProxyRoute{{Name: "api", Path: ptr("/api"), Pool: ptr("next"), Rewrite: ptr("/v1")}}})
	c.Policies[len(c.Policies)-1].WebFirewall = &api.PolicyWebFirewall{Mode: ptr(api.WebFirewallModeBlock)}
	if len(model.Protected(model.Effective(c))) != 1 {
		t.Fatal("the web firewall is off")
	}
	at := running(t, c)(443)
	claim := func(r *http.Request) {
		r.Header.Set("X-Ngfw-Route", "svc_shop::api")
		r.Header.Set("X-Ngfw-Service", "shop")
	}
	// The web firewall does not run here, so the proxy goes around it once it noticed.
	time.Sleep(1500 * time.Millisecond)
	for path, want := range map[string]string{"/": "old /", "/api/x?a=b": "next /v1/x?a=b"} {
		a := visit(t, at, "GET", "https://shop.example.com"+path, nil, claim)
		if got := a.Server + " " + a.said.Path; got != want || a.Headers.Get("X-Who") != "127.0.0.1" || a.Headers.Get("X-Ngfw-Route") != "" || a.Header.Get("X-Out") != "1" {
			t.Errorf("%s: %s %+v", path, a.Status, a.said)
		}
	}
	if a := visit(t, at, "GET", "https://shop.example.com/api/go?to=/v1/login", nil, nil); a.Header.Get("Location") != "/api/login" {
		t.Errorf("redirect: %v", a.Header)
	}
}

// A proxy in front of the firewall tells who the visitor is.
func TestProxyProtocol(t *testing.T) {
	c := site([]api.ServerPool{echo(t, "web")}, api.ReverseProxy{Name: "shop", Pool: "web", Mode: ptr(api.ReverseProxyModeHttp), VisitorAddress: &api.ProxyVisitorAddress{From: ptr(api.ProxyVisitorAddressFromProxyProtocol), Trusted: &[]string{"local"}}})
	conn, err := net.Dial("tcp", running(t, c)(80))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "PROXY TCP4 203.0.113.7 198.51.100.1 1000 80\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if b, _ := io.ReadAll(conn); !strings.Contains(string(b), `"X-Forwarded-For":["203.0.113.7"]`) {
		t.Errorf("%s", b)
	}
}

// redialer goes to the same address, whatever the name.
type redialer struct{ address string }

func (d *redialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, d.address)
}
