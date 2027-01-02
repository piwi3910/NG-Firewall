package visitors

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

type nothing struct{}

func (nothing) Check(context.Context, render.Rendered) error       { return nil }
func (nothing) Rules(context.Context, render.Rendered) error       { return nil }
func (nothing) Apply(context.Context, render.Rendered) error       { return nil }
func (nothing) ApplyFiles(context.Context, render.Rendered) error  { return nil }
func (nothing) Elements(context.Context, string) ([]string, error) { return nil, nil }
func (nothing) UpdateSets(context.Context, string) error           { return nil }

const password = "long enough pw"

// configuration publishes one server under several names.
func configuration(t *testing.T, address string, port int, visitorHost string) model.Config {
	t.Helper()
	hash, err := passwd.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	c := engine.FirstConfig([]string{"a0", "b0"})
	c.Users[0].Password = &hash
	for _, n := range []string{"anna", "bert"} {
		c.Users = append(c.Users, api.User{Name: n, Password: &hash})
	}
	c.Groups = []api.Group{{Name: "family", Members: &[]string{"anna"}}}
	c.Acme = &api.Acme{AcceptTerms: model.Ptr(true)}
	c.Certificates = &[]api.Certificate{{Name: "web", Domains: []string{"wiki.example.com", "photos.example.com", "public.example.com", "login.example.com"}, Challenge: "http", Zone: &c.Zones[0].Name}}
	c.Services = append(c.Services, api.Service{Name: "web-test", Protocol: "tcp", Ports: &[]string{"443"}})
	c.ServerPools = &[]api.ServerPool{{Name: "app", Servers: []api.PublishedServer{{Name: "one", Address: address, Port: port}}}}
	if visitorHost != "" {
		c.SignIn.VisitorHost = &visitorHost
	}
	publish := func(name, host, path string, users []string, in *api.VisitorSignIn) {
		p := api.Policy{Name: name, From: c.Zones[0].Name, Action: api.PolicyActionAllow, Services: &[]string{"web-test"}, SignIn: in,
			SendTo: &api.SendTo{Pool: model.Ptr("app"), Certificate: model.Ptr("web"), HostNames: &[]string{host}}}
		if path != "" {
			p.SendTo.Path = &path
		}
		if users != nil {
			p.Users = &users
		}
		c.Policies = append(c.Policies, p)
	}
	in := func(open ...string) *api.VisitorSignIn {
		return &api.VisitorSignIn{Enabled: model.Ptr(true), OpenPaths: &open}
	}
	publish("wiki", "wiki.example.com", "", nil, in("/api/hook"))
	publish("photos", "photos.example.com", "", []string{"family"}, in())
	publish("public", "public.example.com", "", nil, nil)
	publish("public-admin", "public.example.com", "/admin", []string{"family"}, in())
	if ps := model.Validate(c); len(ps) > 0 {
		t.Fatalf("problems: %+v", ps)
	}
	return c
}

type firewall struct {
	t       *testing.T
	m       *Manager
	e       *engine.Engine
	port    int
	journal []string
}

// open runs the proxy as it is on a firewall, with the page behind it.
func open(t *testing.T, visitorHost string, change ...func(*model.Config)) *firewall {
	t.Helper()
	if _, err := exec.LookPath("haproxy"); err != nil {
		t.Skip("haproxy is not installed")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/move" {
			http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
			return
		}
		fmt.Fprintf(w, "path=%s user=%s spoofed=%s cookie=%s", r.URL.RequestURI(), r.Header.Get("X-Forwarded-User"), r.Header["X_forwarded_user"], r.Header.Get("Cookie"))
	}))
	t.Cleanup(server.Close)
	host, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	n, _ := strconv.Atoi(port)
	c := configuration(t, host, n, visitorHost)
	for _, f := range change {
		f(&c)
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "visitors.map")
	m := New(file, filepath.Join(dir, "stats.sock"))
	e, err := engine.Open(filepath.Join(dir, "state"), nothing{}, func() model.Config { return c }, m)
	if err != nil {
		t.Fatal(err)
	}
	f := &firewall{t: t, m: m, e: e}
	m.Auth = auth.New(e)
	m.Log = func(user, address, detail string, err error) {
		f.journal = append(f.journal, fmt.Sprintf("%s %s %s %v", user, address, detail, err == nil))
	}
	f.now()
	if err := m.Prepare(model.Effective(c)); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	t.Cleanup(func() { stop(); <-done })

	eff := model.Effective(c)
	if err := certs.New(dir, nil, nil).Prepare(eff); err != nil {
		t.Fatal(err)
	}
	text := render.Render(eff, nil).Files[render.ProxyFile].Content
	text = strings.NewReplacer(render.ProxySocket, m.socket, render.VisitorFile, file, render.CertificateDir, dir, "maxconn 10000", "maxconn 100", " "+away+":", " 127.0.0.1:").Replace(text)
	// The machine that builds this may have no IPv6.
	text = regexp.MustCompile(`(?m)^    (user|group|chroot|bind :::).*$`).ReplaceAllString(text, "")
	if err := os.WriteFile(filepath.Join(dir, "cfg"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	cmd := exec.CommandContext(ctx, "haproxy", "-db", "-f", filepath.Join(dir, "cfg"))
	cmd.Stdout, cmd.Stderr = &said, &said
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(said.String())
		}
	})
	for _, l := range model.Listeners(eff) {
		if l.Port == 443 {
			f.port = l.Local
		}
	}
	f.until("the proxy", func() bool {
		for _, p := range []int{f.port, model.VisitorPort} {
			k, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				return false
			}
			k.Close()
		}
		return true
	})
	return f
}

// now tells the manager about the configuration, as the engine does.
func (f *firewall) now() { f.m.Running(model.Effective(f.e.View())) }

func (f *firewall) until(what string, ok func() bool) {
	f.t.Helper()
	for range 100 {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	f.t.Fatalf("waited in vain for %s", what)
}

// browser is somebody who follows redirects and keeps cookies.
type browser struct {
	f     *firewall
	c     *http.Client
	trail []string
}

func (f *firewall) browser() *browser {
	jar, _ := cookiejar.New(nil)
	b := &browser{f: f}
	b.c = &http.Client{Jar: jar, Timeout: 20 * time.Second,
		Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", f.port))
		}},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			b.trail = append(b.trail, r.URL.Host+r.URL.Path)
			if len(via) > 8 {
				return fmt.Errorf("goes in circles: %v", b.trail)
			}
			return nil
		}}
	return b
}

func (b *browser) do(method, address, form string, headers ...string) (status int, at, body string) {
	b.f.t.Helper()
	r, err := http.NewRequest(method, address, strings.NewReader(form))
	if err != nil {
		b.f.t.Fatal(err)
	}
	r.Header.Set("Accept", "text/html,*/*")
	if form != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header[headers[i]] = []string{headers[i+1]}
	}
	b.trail = nil
	resp, err := b.c.Do(r)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer resp.Body.Close()
	text, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Request.URL.String(), string(text)
}

func (b *browser) get(address string, headers ...string) (int, string, string) {
	b.f.t.Helper()
	return b.do("GET", address, "", headers...)
}

var hidden = regexp.MustCompile(`type="hidden" name="(\w+)" value="([^"]*)"`)

// signIn fills in the form of a page.
func (b *browser) signIn(at, page, user, password string) (int, string, string) {
	b.f.t.Helper()
	v := url.Values{"user": {user}, "password": {password}}
	for _, m := range hidden.FindAllStringSubmatch(page, -1) {
		v.Set(m[1], strings.NewReplacer("&amp;", "&", "&#43;", "+").Replace(m[2]))
	}
	u, _ := url.Parse(at)
	return b.do("POST", "https://"+u.Host+"/.ngfw/sign-in", v.Encode(), "Origin", "https://"+u.Host, "Sec-Fetch-Site", "same-origin")
}

func TestVisitorsSignInFirst(t *testing.T) {
	f := open(t, "")
	b := f.browser()

	// What does not ask for it stays as it was, and nobody can claim a name.
	status, _, body := b.get("https://public.example.com/x", "X-Forwarded-User", "root", "X_forwarded_user", "root")
	if status != 200 || body != "path=/x user= spoofed=[] cookie=" {
		t.Fatal(status, body)
	}
	if status, _, body = b.get("https://wiki.example.com/api/hook/1", "X-Forwarded-User", "root"); status != 200 || !strings.Contains(body, "user= ") {
		t.Error("an open path asks for a sign-in:", status, body)
	}
	for _, p := range []string{"/api/hooks", "/api", "/api/hook/%2e%2e/secret", "/%61pi/other"} {
		if _, _, body := b.get("https://wiki.example.com" + p); strings.HasPrefix(body, "path=") {
			t.Error(p, "is open:", body)
		}
	}
	// A program gets an error instead of a page.
	if status, _, body = b.get("https://wiki.example.com/", "Accept", "application/json"); status != 401 {
		t.Error(status, body)
	}
	if status, _, _ = b.do("POST", "https://wiki.example.com/", "a=b"); status != 401 {
		t.Error(status)
	}

	status, at, page := b.get("https://wiki.example.com/a%20b?x=1&y=%26z")
	if status != 200 || !strings.Contains(page, "Sign in to wiki.example.com") || !strings.HasPrefix(at, "https://wiki.example.com/.ngfw/sign-in?") {
		t.Fatal(status, at, page)
	}
	if strings.Contains(at, "for=wiki") {
		t.Error("the address tells the name of the policy")
	}
	if status, _, body = b.signIn(at, page, "anna", "wrong"); status != 422 || !strings.Contains(body, "not correct") {
		t.Fatal(status, body)
	}
	status, at, body = b.signIn(at, page, "anna", password)
	if status != 200 || at != "https://wiki.example.com/a%20b?x=1&y=%26z" || body != "path=/a%20b?x=1&y=%26z user=anna spoofed=[] cookie=" {
		t.Fatal(status, at, body)
	}
	if want := []string{"anna 127.0.0.1 wiki.example.com false", "anna 127.0.0.1 wiki.example.com true"}; !slices.Equal(f.journal, want) {
		t.Errorf("journal: %q", f.journal)
	}
	// The server sees its own cookies, but not that of the firewall.
	u, _ := url.Parse("https://wiki.example.com/")
	b.c.Jar.SetCookies(u, []*http.Cookie{{Name: "a", Value: "1"}, {Name: "b", Value: "2"}})
	if _, _, body = b.get("https://wiki.example.com/", "X-Forwarded-User", "root"); !strings.HasSuffix(body, "user=anna spoofed=[] cookie=a=1; b=2") {
		t.Error(body)
	}
	if status, _, _ = b.do("POST", "https://wiki.example.com/", "a=b"); status != 200 {
		t.Error("a form of somebody who signed in is refused:", status)
	}

	// Each name asks by itself, and only lets in whom the policy names.
	other := f.browser()
	_, at, page = other.get("https://photos.example.com/album")
	if status, _, body = other.signIn(at, page, "bert", password); status != 403 || !strings.Contains(body, "signed in as bert, but") {
		t.Fatal(status, body)
	}
	if status, _, body = other.get("https://photos.example.com/album"); status != 403 {
		t.Error(status, body)
	}
	if status, _, _ = other.do("POST", "https://photos.example.com/", "a=b"); status != 401 {
		t.Error(status)
	}
	// One name with two policies: the stricter one holds for its path.
	if status, _, body = other.get("https://public.example.com/%61dmin/x"); status != 200 || !strings.Contains(body, "Sign in to") {
		t.Error(status, body)
	}

	// Another site cannot send the form.
	if status, _, _ = f.browser().do("POST", "https://wiki.example.com/.ngfw/sign-in", "user=anna", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"); status != 403 {
		t.Error(status)
	}

	// Whoever loses access is out with the next request.
	names := func() (out []string) {
		for _, v := range f.m.Status() {
			out = append(out, v.User+" "+strings.Join(v.Servers, ","))
		}
		return out
	}
	if got := names(); !slices.Equal(got, []string{"bert wiki", "anna wiki,photos,public-admin"}) {
		t.Errorf("visitors: %q", got)
	}
	if err := f.m.End(t.Context(), "bert"); err != nil || len(names()) != 1 {
		t.Error(err, names())
	}
	if err := f.e.EditUser("anna", func(u *api.User) error { u.Disabled = model.Ptr(true); return nil }); err != nil {
		t.Fatal(err)
	}
	f.now()
	f.until("anna to be out", func() bool {
		_, _, body := b.get("https://wiki.example.com/")
		return strings.Contains(body, "Sign in to")
	})
}

func TestVisitorsStaySignedInOverAnUpdate(t *testing.T) {
	f := open(t, "")
	dir := t.TempDir()
	c := model.Effective(f.e.View())
	start := func() *Manager {
		m := New(filepath.Join(dir, "visitors.map"), filepath.Join(dir, "none.sock"))
		m.Keep(filepath.Join(dir, "visitors.json"))
		m.Running(c)
		return m
	}
	list := func() string {
		b, err := os.ReadFile(filepath.Join(dir, "visitors.map"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	m := start()
	if err := m.add("token", "198.51.100.7", f.m.Auth.Prove(auth.Login{User: "anna"})); err != nil {
		t.Fatal(err)
	}
	if err := m.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := list()
	m = start()
	if err := m.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if who, _, ok := m.find("token"); !ok || who.Name != "anna" || !strings.Contains(before, "anna") || list() != before || m.Status()[0].Address != "198.51.100.7" {
		t.Errorf("after the update: %+v %v\n%s\n%s", who, ok, before, list())
	}

	// Nobody stays in the list whom the service no longer knows.
	if err := os.Remove(filepath.Join(dir, "visitors.json")); err != nil {
		t.Fatal(err)
	}
	if err := start().refresh(t.Context()); err != nil || list() != "" {
		t.Errorf("after a restart of the machine: %v %q", err, list())
	}
}

func TestARequiredSecondFactorCounts(t *testing.T) {
	f := open(t, "", func(c *model.Config) { c.SignIn.RequireTwoFactor = model.Ptr(true) })
	b := f.browser()
	_, at, body := b.get("https://wiki.example.com/")
	_, _, body = b.signIn(at, body, "anna", password)
	if strings.Contains(body, "path=/") || !strings.Contains(body, "second factor") {
		t.Errorf("anna, who has no second factor: %s", body)
	}
	if _, _, body = b.get("https://wiki.example.com/"); strings.Contains(body, "path=/") || len(f.m.Status()) > 0 {
		t.Errorf("anna is in: %s", body)
	}
}

func TestOneSignInForAll(t *testing.T) {
	f := open(t, "login.example.com")
	b := f.browser()
	_, at, page := b.get("https://wiki.example.com/deep?q=1")
	if !strings.HasPrefix(at, "https://login.example.com/.ngfw/sign-in?") || !strings.Contains(page, "Sign in to wiki.example.com") {
		t.Fatal(at, page)
	}
	status, at, body := b.signIn(at, page, "anna", password)
	if status != 200 || at != "https://wiki.example.com/deep?q=1" || !strings.Contains(body, "user=anna") {
		t.Fatal(status, at, body, b.trail)
	}
	// The next one opens without a question.
	if status, at, body = b.get("https://photos.example.com/album"); status != 200 || at != "https://photos.example.com/album" || !strings.Contains(body, "user=anna") {
		t.Fatal(status, at, body, b.trail)
	}
	// The name for signing in has no server of its own.
	if status, _, _ = b.get("https://login.example.com/"); status != 404 {
		t.Error(status)
	}
	// Signing out at one name counts for all.
	if status, _, body = b.do("POST", "https://photos.example.com/.ngfw/sign-out", "", "Sec-Fetch-Site", "same-origin"); !strings.Contains(body, "Sign in to") {
		t.Fatal(status, body, b.trail)
	}
	if _, _, body = b.get("https://wiki.example.com/"); !strings.Contains(body, "Sign in to") {
		t.Error("still in after signing out:", body)
	}
}

func TestASessionGoesNowhereElse(t *testing.T) {
	f := open(t, "login.example.com")
	b := f.browser()
	_, at, page := b.get("https://wiki.example.com/")
	b.signIn(at, page, "anna", password)

	stop := f.browser()
	stop.c.Jar = b.c.Jar
	stop.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, q := range []string{"host=evil.example&state=x&to=/", "host=wiki.example.com:9999&state=x&to=/", "host=wiki.example.com&to=/", "host=public.example.com.evil.example&state=x"} {
		if status, _, body := stop.get("https://login.example.com/.ngfw/sign-in?" + q); status != 400 {
			t.Error(q, status, body)
		}
	}
	// The code from a link of somebody else is of no use in another browser.
	r, _ := http.NewRequest("GET", "https://login.example.com/.ngfw/sign-in?host=wiki.example.com&to=/&state="+digest("of the attacker"), nil)
	resp, err := stop.c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	link := resp.Header.Get("Location")
	if !strings.HasPrefix(link, "https://wiki.example.com/.ngfw/enter?code=") {
		t.Fatal(link)
	}
	fresh := f.browser()
	if _, _, body := fresh.get(link); !strings.Contains(body, "Sign in to") {
		t.Error("a stolen code works:", body)
	}

	for to, want := range map[string]string{
		"/a?b=c#d": "/a?b=c#d", "": "/", "//evil.example": "/", "/\\evil.example": "/", "https://evil.example/": "/", "evil": "/",
		"/.ngfw/sign-in?to=/": "/", "/%2engfw/enter": "/", "/a\r\nSet-Cookie: x": "/",
	} {
		if got := inside(to); got != want {
			t.Errorf("inside(%q) = %q, want %q", to, got, want)
		}
	}
}
