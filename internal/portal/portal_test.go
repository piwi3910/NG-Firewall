package portal_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/audit"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	sshbroker "github.com/azrtydxb/Kuvryn-Guard/internal/bastion/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
	"github.com/azrtydxb/Kuvryn-Guard/internal/portal"
	"github.com/azrtydxb/Kuvryn-Guard/internal/portal/broker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/visitors"
)

type nothing struct{}

func (nothing) Check(context.Context, render.Rendered) error       { return nil }
func (nothing) Rules(context.Context, render.Rendered) error       { return nil }
func (nothing) Apply(context.Context, render.Rendered) error       { return nil }
func (nothing) ApplyFiles(context.Context, render.Rendered) error  { return nil }
func (nothing) Elements(context.Context, string) ([]string, error) { return nil, nil }
func (nothing) UpdateSets(context.Context, string) error           { return nil }

const password = "long enough pw"

// listen starts a server that gives each connection to f.
func listen(t *testing.T, f func(net.Conn)) int {
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// shell is an SSH server that says how large the screen is and repeats what it gets.
func shell(t *testing.T) int {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromKey(k)
	config := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	config.AddHostKey(key)
	return listen(t, func(raw net.Conn) {
		_, channels, requests, err := ssh.NewServerConn(raw, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		for nc := range channels {
			ch, rs, _ := nc.Accept()
			go func() {
				for r := range rs {
					switch r.Type {
					case "pty-req":
						var p struct {
							Term                         string
							Columns, Rows, Width, Height uint32
							Modes                        string
						}
						_ = ssh.Unmarshal(r.Payload, &p)
						fmt.Fprintf(ch, "%s %dx%d\n", p.Term, p.Columns, p.Rows)
					case "window-change":
						var p struct{ Columns, Rows, Width, Height uint32 }
						_ = ssh.Unmarshal(r.Payload, &p)
						fmt.Fprintf(ch, "now %dx%d\n", p.Columns, p.Rows)
					case "shell":
						go func() {
							_, _ = io.Copy(ch, ch)
							_ = ch.Close()
						}()
					case "subsystem":
						go func() {
							if s, err := sftp.NewServer(ch); err == nil {
								_ = s.Serve()
							}
							_ = ch.Close()
						}()
					}
					_ = r.Reply(true, nil)
				}
			}()
		}
	})
}

// here is an address of this machine that others can reach.
func here(t *testing.T) string {
	all, _ := net.InterfaceAddrs()
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr().String()
		}
	}
	t.Skip("this machine has no address")
	return ""
}

type world struct {
	*testing.T
	e      *engine.Engine
	b      *broker.Broker
	people *visitors.Manager
	url    string
	mu     sync.Mutex
	record []string
}

func start(t *testing.T, own func(netip.Addr) bool) *world {
	t.Helper()
	dir := t.TempDir()
	hash, err := passwd.Hash(password)
	if err != nil {
		t.Fatal(err)
	}
	at := here(t)
	vnc := listen(t, func(c net.Conn) { fmt.Fprint(c, "RFB 003.008\n"); _, _ = io.Copy(c, c); c.Close() })
	first := engine.FirstConfig([]string{"a0", "b0"})
	first.Users[0].Password = &hash
	first.Users = append(first.Users, api.User{Name: "anna", Password: &hash}, api.User{Name: "bert", Password: &hash})
	first.Acme = &api.Acme{AcceptTerms: model.Ptr(true)}
	first.Certificates = &[]api.Certificate{{Name: "vpn", Domains: []string{"vpn.example.com", "nas.vpn.example.com"}, Challenge: "http", Zone: &first.Zones[0].Name}}
	first.Portal = &api.Portal{Enabled: model.Ptr(true), HostName: model.Ptr("vpn.example.com"), Certificate: model.Ptr("vpn"), From: &[]string{first.Zones[0].Name}, WithoutTwoFactor: model.Ptr(true), Title: model.Ptr("Example")}
	first.PortalApps = &[]api.PortalApp{
		{Name: "nas", Label: model.Ptr("Files"), Address: "192.168.77.2", Path: model.Ptr("/home"), Users: &[]string{"anna"}},
		{Name: "desk", Address: at, Port: &vnc, Kind: model.Ptr(api.PortalAppKindVnc), Users: &[]string{"anna"}},
		{Name: "office", Address: at, Port: model.Ptr(windows(t, 2)), Kind: model.Ptr(api.PortalAppKindRdp), Users: &[]string{"anna"}},
		{Name: "linux", Address: at, Port: model.Ptr(windows(t, 1)), Kind: model.Ptr(api.PortalAppKindRdp), Users: &[]string{"anna"}},
		{Name: "linux-too", Address: at, Port: model.Ptr(windows(t, 1)), Kind: model.Ptr(api.PortalAppKindRdp), WithoutNla: model.Ptr(true), Users: &[]string{"anna"}},
		{Name: "ancient", Address: at, Port: model.Ptr(windows(t, 0)), Kind: model.Ptr(api.PortalAppKindRdp), WithoutNla: model.Ptr(true), Users: &[]string{"anna"}},
	}
	first.SshServers = &[]api.SshServer{
		{Name: "web", Address: at, Port: model.Ptr(shell(t)), Password: model.Ptr("x"), Users: &[]string{"anna"}, Portal: model.Ptr(true), Record: model.Ptr(true), PortalFiles: model.Ptr(true)},
		{Name: "plain", Address: at, Password: model.Ptr("x"), Users: &[]string{"bert"}, Portal: model.Ptr(true)},
		{Name: "hidden", Address: at, Users: &[]string{"anna"}},
	}
	if ps := model.Validate(first); len(ps) > 0 {
		t.Fatalf("problems: %+v", ps)
	}
	people := visitors.New(filepath.Join(dir, "visitors.map"), filepath.Join(dir, "none.sock"))
	bast := sshbroker.New(dir, dir, dir)
	w := &world{T: t, people: people, b: broker.New(dir, people, bast)}
	w.b.Record = func(user, _, action, detail string, err error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.record = append(w.record, fmt.Sprintf("%s: %s: %s %v", user, action, detail, err == nil))
	}
	if w.e, err = engine.Open(dir, nothing{}, func() model.Config { return first }, people, bast, w.b); err != nil {
		t.Fatal(err)
	}
	a := auth.New(w.e)
	people.Auth = a
	w.b.Contents = w.e.Contents
	bast.Use(w.e.Effective, a, audit.New(filepath.Join(dir, "audit.jsonl")))
	c := w.e.Effective()
	people.Running(c)
	bast.Running(c)
	w.b.Running(c)

	s := portal.ForTest(filepath.Join(dir, "portal.sock"), filepath.Join(dir, "bastion.sock"), dir, fstest.MapFS{"index.html": {Data: []byte("the page")}, "assets/a.js": {Data: []byte("1")}}, own)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.url = "http://" + l.Addr().String()
	done := make(chan struct{})
	ctx, stop := context.WithCancel(t.Context())
	go func() { defer close(done); _ = s.Serve(ctx, l) }()
	t.Cleanup(func() {
		stop()
		<-done
		time.Sleep(100 * time.Millisecond) // the last report
		off := w.e.Effective()
		off.Portal = nil
		w.b.Running(off)
		bast.Running(off)
		_ = os.Remove(filepath.Join(dir, "none"))
	})
	return w
}

// use makes a configuration the running one.
func (w *world) use(c model.Config) {
	w.Helper()
	d, err := w.e.SetDraft(w.e.Draft().Revision, c)
	if err != nil {
		w.Fatal(err)
	}
	if _, err := w.e.Commit(w.Context(), "test", d.Revision, "", 0); err != nil {
		w.Fatal(err, d.Problems)
	}
}

// signIn returns the token of a new session.
func (w *world) signIn(user string) string {
	w.Helper()
	r := httptest.NewRequest("POST", "https://vpn.example.com/.ngfw/sign-in", strings.NewReader(url.Values{"user": {user}, "password": {password}, "to": {"/"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set(render.VisitorAddress, "198.51.100.7")
	a := httptest.NewRecorder()
	w.people.Handler().ServeHTTP(a, r)
	for _, c := range a.Result().Cookies() {
		if c.Name == render.VisitorCookie {
			return c.Value
		}
	}
	w.Fatalf("%s is not in: %d %s", user, a.Code, a.Body)
	return ""
}

func (w *world) get(path, token string) (int, string, http.Header) {
	w.Helper()
	r, _ := http.NewRequest("GET", w.url+path, nil)
	r.Header.Set(render.PortalToken, token)
	a, err := http.DefaultClient.Do(r)
	if err != nil {
		w.Fatal(err)
	}
	defer a.Body.Close()
	b, _ := io.ReadAll(a.Body)
	return a.StatusCode, string(b), a.Header
}

func (w *world) dial(path, token, origin string) (*websocket.Conn, error) {
	h := http.Header{render.PortalToken: {token}}
	if origin != "" {
		h.Set("Origin", origin)
	}
	c, _, err := websocket.Dial(w.Context(), w.url+path, &websocket.DialOptions{HTTPHeader: h})
	if err == nil {
		w.Cleanup(func() { c.CloseNow() })
	}
	return c, err
}

// until reads until the text is there.
func (w *world) until(c *websocket.Conn, want string) {
	w.Helper()
	ctx, stop := context.WithTimeout(w.Context(), 15*time.Second)
	defer stop()
	got := ""
	for !strings.Contains(got, want) {
		_, b, err := c.Read(ctx)
		if err != nil {
			w.Fatalf("%q did not come, only %q: %v", want, got, err)
		}
		got += string(b)
	}
}

// ends waits for the end and returns the reason.
func (w *world) ends(c *websocket.Conn) string {
	w.Helper()
	ctx, stop := context.WithTimeout(w.Context(), 15*time.Second)
	defer stop()
	for {
		if _, _, err := c.Read(ctx); err != nil {
			var e websocket.CloseError
			if ctx.Err() != nil || !asClose(err, &e) {
				w.Fatalf("no end: %v", err)
			}
			return e.Reason
		}
	}
}

func asClose(err error, e *websocket.CloseError) bool {
	for err != nil {
		if x, ok := err.(websocket.CloseError); ok { //nolint:errorlint // the loop unwraps
			*e = x
			return true
		}
		u, ok := err.(interface{ Unwrap() error }) //nolint:errorlint // as above
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func nowhere(netip.Addr) bool { return false }

func TestThePageShowsWhatIsYours(t *testing.T) {
	w := start(t, nowhere)
	anna, bert := w.signIn("anna"), w.signIn("bert")
	status, body, head := w.get("/api/page", anna)
	var p portal.Page
	if err := json.Unmarshal([]byte(body), &p); err != nil || status != 200 {
		t.Fatal(status, body)
	}
	var got []string
	for _, a := range p.Apps {
		got = append(got, string(a.Kind)+" "+a.Label+" "+a.Link)
	}
	if want := []string{"rdp ancient ", "vnc desk ", "website Files https://nas.vpn.example.com/home", "rdp linux ", "rdp linux-too ", "rdp office ", "ssh web "}; p.Title != "Example" || p.User != "anna" || !slices.Equal(got, want) {
		t.Errorf("%+v", p)
	}
	if strings.Contains(body, "192.168.77.2") {
		t.Error("the page tells inside addresses")
	}
	if !strings.Contains(head.Get("Content-Security-Policy"), "default-src 'none'") || head.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", head)
	}
	if status, body, _ := w.get("/api/page", bert); status != 200 || strings.Contains(body, "web") {
		t.Errorf("bert: %d %s", status, body)
	}
	for _, token := range []string{"", "made up"} {
		if status, body, _ := w.get("/api/page", token); status != 403 || strings.Contains(body, "apps") {
			t.Errorf("%q: %d %s", token, status, body)
		}
	}
	for path, want := range map[string]int{"/": 200, "/assets/a.js": 200, "/assets/": 404, "/api/x": 404, "/assets/..%2f..%2fx": 404} {
		if status, _, _ := w.get(path, anna); status != want {
			t.Errorf("%s: %d", path, status)
		}
	}
	if s := w.b.Status(); !s.Enabled || len(s.Users) != 2 || s.Users[1].User != "anna" || s.Users[1].Apps != 7 || *s.Address != "https://vpn.example.com" {
		t.Errorf("status: %+v", s)
	}
}

func TestTerminalsAndScreens(t *testing.T) {
	w := start(t, nowhere)
	anna, bert := w.signIn("anna"), w.signIn("bert")

	// Another site on the portal cannot use the session of a visitor.
	if _, err := w.dial("/api/ssh?name=web", anna, "https://nas.vpn.example.com"); err == nil {
		t.Error("a page of another site opens a terminal")
	}
	for path, token := range map[string]string{"/api/ssh?name=web": bert, "/api/ssh?name=hidden": anna, "/api/vnc?name=nas": anna, "/api/files?name=nas": anna, "/api/files?name=plain": bert, "/api/rdp?name=desk": anna, "/api/vnc?name=office": anna, "/api/vnc?name=desk": "made up"} {
		c, err := w.dial(path, token, "")
		if err != nil {
			t.Fatal(err)
		}
		if why := w.ends(c); why == "" || strings.Contains(why, "answer") {
			t.Errorf("%s: %q", path, why)
		}
	}

	term, err := w.dial("/api/ssh?name=web", anna, w.url)
	if err != nil {
		t.Fatal(err)
	}
	send := func(k websocket.MessageType, s string) {
		if err := term.Write(t.Context(), k, []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	send(websocket.MessageText, `{"cols":90,"rows":30}`)
	w.until(term, "xterm-256color 90x30")
	send(websocket.MessageBinary, "hello\n")
	w.until(term, "hello")
	send(websocket.MessageText, `{"cols":100,"rows":40}`)
	w.until(term, "now 100x40")

	desk, err := w.dial("/api/vnc?name=desk", anna, "")
	if err != nil {
		t.Fatal(err)
	}
	w.until(desk, "RFB 003.008")
	if err := desk.Write(t.Context(), websocket.MessageBinary, []byte("keys")); err != nil {
		t.Fatal(err)
	}
	w.until(desk, "keys")
	for range 100 {
		if len(w.b.Status().Sessions) == 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if s := w.b.Status(); len(s.Sessions) != 2 || !s.Running {
		t.Errorf("status: %+v", s)
	}

	// Signing out ends both.
	if err := w.people.End(t.Context(), "anna"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*websocket.Conn{term, desk} {
		if why := w.ends(c); why != "You are signed out" {
			t.Errorf("the end: %q", why)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !slices.Contains(w.record, "anna: Open an app on the SSL VPN portal: desk, screen true") || !slices.Contains(w.record, "anna: Open an app on the SSL VPN portal: hidden false") {
		t.Errorf("record: %q", w.record)
	}
}

func TestNothingLeadsToTheFirewall(t *testing.T) {
	w := start(t, portal.Own)
	anna := w.signIn("anna")
	for _, path := range []string{"/api/ssh?name=web", "/api/vnc?name=desk"} {
		c, err := w.dial(path, anna, "")
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Write(t.Context(), websocket.MessageText, []byte(`{"cols":90,"rows":30}`))
		if why := w.ends(c); !strings.Contains(why, "does not answer") {
			t.Errorf("%s: %q", path, why)
		}
	}
}
