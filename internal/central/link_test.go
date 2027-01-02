package central

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// machine applies nothing, but can cut the connection for some configurations.
type machine struct{ applied func(r render.Rendered) }

func (m *machine) Check(context.Context, render.Rendered) error { return nil }
func (m *machine) Apply(_ context.Context, r render.Rendered) error {
	if m.applied != nil {
		m.applied(r)
	}
	return nil
}
func (m *machine) Rules(context.Context, render.Rendered) error       { return nil }
func (m *machine) ApplyFiles(context.Context, render.Rendered) error  { return nil }
func (m *machine) UpdateSets(context.Context, string) error           { return nil }
func (m *machine) Elements(context.Context, string) ([]string, error) { return nil, nil }

type box struct {
	*Manager
	t    *testing.T
	dir  string
	stop func()
}

var quick = timings{50 * time.Millisecond, 700 * time.Millisecond, 200 * time.Millisecond, time.Hour}

func start(t *testing.T, dir string, sys engine.System) *box {
	t.Helper()
	return startWith(t, dir, sys, quick)
}

func startWith(t *testing.T, dir string, sys engine.System, tm timings) *box {
	t.Helper()
	m := New(dir, "test")
	m.time = tm
	e, err := engine.Open(dir, sys, func() model.Config { return engine.FirstConfig([]string{"a0", "b0"}) }, m)
	if err != nil {
		t.Fatal(err)
	}
	m.Attach(e)
	ctx, cancel := context.WithCancel(context.Background())
	e.Start(ctx)
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	b := &box{Manager: m, t: t, dir: dir}
	b.stop = func() { cancel(); <-done }
	t.Cleanup(b.stop)
	return b
}

// set commits commands, such as "dns domain x.example".
func (b *box) set(commands ...string) {
	b.t.Helper()
	if err := b.try(commands...); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) try(commands ...string) error {
	_, err := b.engine.Change(context.Background(), "ann", "", 0, func(c *model.Config) error {
		tr, _ := conf.ToTree(*c)
		for _, l := range commands {
			ws, _ := conf.Split(l)
			do := conf.Set
			if ws[0] == "delete" {
				do, ws = conf.Delete, ws[1:]
			}
			if err := do(tr, ws); err != nil {
				return err
			}
		}
		next, err := conf.FromTree(tr)
		*c = next
		return err
	})
	return err
}

func (b *box) config() model.Config { return b.engine.View() }

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func (b *box) domain(want string) {
	b.t.Helper()
	eventually(b.t, "domain "+want, func() bool { return model.Str(b.config().Dns.Domain) == want })
}

// kept waits until the firewall holds what it has in force.
func (b *box) kept() {
	b.t.Helper()
	eventually(b.t, "kept", func() bool {
		s := b.Status().Server
		_, v := b.engine.Running()
		return s != nil && v.ConfirmBy == nil && !s.Trying && s.Issued != nil && s.Refused == nil
	})
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

func newHub(t *testing.T) (*box, string) {
	port := freePort(t)
	hub := start(t, t.TempDir(), &machine{})
	hub.set("central role server", "central address 127.0.0.1:"+port, "central port "+port)
	eventually(t, "server", func() bool { s, _ := hub.parts(); return s != nil })
	return hub, port
}

func (b *box) join(hub *box, name string) {
	b.t.Helper()
	c, err := hub.Invite(context.Background(), name)
	if err != nil {
		b.t.Fatal(err)
	}
	if err := b.Join(context.Background(), "ann", c.Code); err != nil {
		b.t.Fatal(err)
	}
	if err := b.Join(context.Background(), "ann", c.Code); err == nil {
		b.t.Error("joined twice")
	}
	eventually(b.t, name+" connected", func() bool {
		return slices.ContainsFunc(hub.Status().Firewalls, func(f api.ManagedFirewallStatus) bool { return f.Name == name && f.Connected })
	})
}

func TestSync(t *testing.T) {
	hub, _ := newHub(t)
	a, b := start(t, t.TempDir(), &machine{}), start(t, t.TempDir(), &machine{})
	a.join(hub, "a")
	b.join(hub, "b")
	hub.set("central shared all all config dns domain one.example", "central shared only-b firewall b config address x value 10.0.0.1")
	a.domain("one.example")
	b.domain("one.example")
	a.kept()
	b.kept()
	if len(a.config().Addresses) != 0 || len(b.config().Addresses) != 1 {
		t.Error("a shared configuration reached the wrong firewall")
	}
	eventually(t, "in sync", func() bool { f := hub.Status().Firewalls; return f[0].InSync && f[1].InSync })
	if d := a.engine.Draft(); len(d.Changes) > 0 {
		t.Errorf("the draft did not follow: %+v", d.Changes)
	}

	// What the server insists on cannot be changed here, the rest can.
	edit := func(f func(c *model.Config)) error {
		d := a.engine.Draft()
		f(&d.Config)
		_, err := a.engine.SetDraft(d.Revision, d.Config, a.Guard)
		return err
	}
	var m *Managed
	if err := edit(func(c *model.Config) { c.Dns.Domain = model.Ptr("mine.example") }); !errors.As(err, &m) {
		t.Errorf("a managed part could be changed: %v", err)
	}
	if err := edit(func(c *model.Config) { c.System.Hostname = "paris" }); err != nil {
		t.Error(err)
	}

	// An earlier version keeps what is managed, and the membership.
	d, err := a.engine.Load(1, a.Guard)
	if err != nil || model.Str(d.Config.Dns.Domain) != "one.example" || !model.IsClient(d.Config) {
		t.Errorf("going back: %v %+v", err, d.Config.Dns)
	}
	if d, err = hub.engine.Load(1); err != nil || !model.IsServer(d.Config) || len(*d.Config.Central.Firewalls) != 2 {
		t.Errorf("going back on the server lost the firewalls: %v", err)
	}

	// Taking it away brings back the own setting.
	hub.set("central shared all disabled")
	a.domain("home.arpa")
	a.kept()
	hub.set("delete central firewall a")
	eventually(t, "a is out", func() bool { s := a.Status().Server; return s.Error != nil })
	if err := a.Leave(context.Background(), "ann"); err != nil {
		t.Error(err)
	}
}

func TestRefused(t *testing.T) {
	hub, _ := newHub(t)
	a := start(t, t.TempDir(), &machine{})
	a.join(hub, "a")
	guest := "central shared all all config policy web from guest to outside action allow"
	hub.set(guest)
	refused := func() string {
		if f := hub.Status().Firewalls[0]; f.Refused != nil {
			return *f.Refused
		}
		return ""
	}
	eventually(t, "refused", func() bool { return strings.Contains(refused(), "guest") })
	if len(a.config().Policies) != 1 {
		t.Error("a part of a refused configuration is in force")
	}
	// The preview says the same before a commit.
	p, err := hub.Preview(context.Background())
	if err != nil || len(p) != 1 || len(p[0].Problems) != 1 || len(p[0].Changes) == 0 {
		t.Errorf("preview: %+v %v", p, err)
	}
	// Once the zone exists here, it fits.
	a.set("zone guest access ping")
	eventually(t, "accepted", func() bool { return len(a.config().Policies) == 2 && refused() == "" })
}

func TestServerDown(t *testing.T) {
	hub, _ := newHub(t)
	dir := t.TempDir()
	a := start(t, dir, &machine{})
	a.join(hub, "a")
	hub.set("central shared all all config dns domain one.example")
	a.domain("one.example")
	a.kept()
	hub.stop()
	a.set("system hostname alone")
	a.stop()
	a = start(t, dir, &machine{}) // restart without a server
	if model.Str(a.config().Dns.Domain) != "one.example" || a.config().System.Hostname != "alone" {
		t.Error("the configuration was lost without the server")
	}
	// Even now nobody can go around the server by editing the file.
	a.stop()
	e, _ := engine.Open(dir, &machine{}, nil)
	if _, err := e.Change(context.Background(), "file", "", 0, func(c *model.Config) error { c.Dns.Domain = model.Ptr("mine.example"); return nil }); err != nil {
		t.Fatal(err)
	}
	a = start(t, dir, &machine{})
	a.domain("one.example")
	hub = start(t, hub.dir, &machine{})
	eventually(t, "back", func() bool { f := hub.Status().Firewalls; return len(f) == 1 && f[0].InSync })
	hub.set("central shared all config dns domain two.example")
	a.domain("two.example")
}

func TestBundleThatCutsTheConnectionIsUndone(t *testing.T) {
	hub, port := newHub(t)
	// The firewall reaches the server through a relay that a domain can break.
	var cut atomic.Bool
	hub.set("delete central address 127.0.0.1:"+port, "central address "+relay(t, port, &cut))
	sys := &machine{}
	a := start(t, t.TempDir(), sys)
	a.join(hub, "a")
	tries := 0
	sys.applied = func(r render.Rendered) { // under the lock of the engine
		bad := false
		for _, f := range r.Files {
			bad = bad || strings.Contains(f.Content, "bad.example")
		}
		if bad && !cut.Load() {
			tries++
		}
		cut.Store(bad)
	}
	hub.set("central shared all all config dns domain bad.example")
	defer func() {
		if t.Failed() {
			t.Logf("%+v\n%+v", *a.Status().Server, hub.Status().Firewalls)
		}
	}()
	eventually(t, "undone for good", func() bool {
		f := hub.Status().Firewalls[0]
		return f.Connected && f.Refused != nil && *f.Refused == lostServer && a.client.saved.Attempts == maxAttempts
	})
	time.Sleep(500 * time.Millisecond)
	if model.Str(a.config().Dns.Domain) != "home.arpa" || tries != maxAttempts {
		t.Errorf("domain %s after %d tries", *a.config().Dns.Domain, tries)
	}
	hub.set("central shared all config dns domain good.example")
	a.domain("good.example")
	a.kept()
}

func TestStrangers(t *testing.T) {
	hub, port := newHub(t)
	id, _ := peer.Load(filepath.Join(t.TempDir(), "key"))
	s, _ := hub.parts()
	for _, proto := range []string{protoLink, nextProtoLink} {
		c, err := peer.Dial(context.Background(), id, "127.0.0.1:"+port, s.id.Fingerprint, proto)
		if err == nil {
			// With TLS 1.3 the refusal arrives with the first read.
			if _, err = c.Read(make([]byte, 1)); err == nil {
				t.Errorf("%s: a firewall that did not join was served", proto)
			}
		}
	}
	// To join, the next name of the product works too.
	if c, err := peer.Dial(context.Background(), id, "127.0.0.1:"+port, s.id.Fingerprint, nextProtoJoin); err != nil {
		t.Error(err)
	} else {
		_ = c.SetDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("joining with the next name: %v", err)
		}
	}
	if _, err := peer.Dial(context.Background(), id, "127.0.0.1:"+port, id.Fingerprint, protoLink); err == nil {
		t.Error("a server with another key was accepted")
	}
	if _, err := hub.admit(context.Background(), "guess", id.Fingerprint); err == nil {
		t.Error("a made-up code works")
	}
	old, _ := hub.Invite(context.Background(), "x")
	if _, err := hub.Invite(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	a := start(t, t.TempDir(), &machine{})
	if err := a.Join(context.Background(), "ann", old.Code); err == nil {
		t.Error("a replaced code works")
	}
	if _, err := hub.Transport("x"); !errors.Is(err, ErrUnknown) {
		t.Error(err)
	}
}

func TestRequestsThroughTheServer(t *testing.T) {
	hub, _ := newHub(t)
	a := start(t, t.TempDir(), &machine{})
	a.API = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.URL.Path)) })
	a.join(hub, "a")
	tr, err := hub.Transport("a")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest("GET", "https://firewall/api/v1/status", nil)
	w, err := tr.RoundTrip(r)
	if err != nil || w.StatusCode != 200 {
		t.Fatal(err, w)
	}
	w.Body.Close()
}

func TestOnlyNewerBundlesForThisFirewallAreTaken(t *testing.T) {
	hub, _ := newHub(t)
	a := start(t, t.TempDir(), &machine{})
	a.join(hub, "a")
	hub.set("central shared all all config dns domain one.example")
	a.domain("one.example")
	a.kept()
	hub.stop() // from here on only this test sends
	s, _ := hub.parts()
	stranger, _ := peer.Load(filepath.Join(t.TempDir(), "key"))
	try := func(name string, key ed25519.PrivateKey, change func(*Bundle)) {
		b := a.client.heldB
		b.Issued = b.Issued.Add(time.Hour)
		change(&b)
		signed, err := b.sign(key)
		if err != nil {
			t.Fatal(err)
		}
		if name == "unsigned" {
			signed.Signature = nil
		}
		if code, err := a.client.receive(signed); err == nil || code != 422 {
			t.Errorf("%s: %d %v", name, code, err)
		}
	}
	key := s.id.Key
	try("unsigned", key, func(*Bundle) {})
	try("of a stranger", stranger.Key, func(*Bundle) {})
	try("for another firewall", key, func(b *Bundle) { b.Firewall = "b" })
	try("the same again", key, func(b *Bundle) { b.Issued = a.client.heldB.Issued })
	try("older", key, func(b *Bundle) { b.Issued = a.client.heldB.Issued.Add(-time.Second) })
	if a.client.saved.Candidate != nil || model.Str(a.config().Dns.Domain) != "one.example" {
		t.Error("something of it was taken")
	}
}

// relay passes connections on to port, until cut is set.
func relay(t *testing.T, port string, cut *atomic.Bool) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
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
			if cut.Load() {
				c.Close()
				continue
			}
			go func() {
				d, err := net.Dial("tcp", "127.0.0.1:"+port)
				if err != nil {
					c.Close()
					return
				}
				go func() { _, _ = c.(*net.TCPConn).ReadFrom(d); c.Close() }()
				_, _ = d.(*net.TCPConn).ReadFrom(c)
				d.Close()
			}()
		}
	}()
	return l.Addr().String()
}

func TestRestartWhileABundleIsOnTrial(t *testing.T) {
	hub, port := newHub(t)
	var cut atomic.Bool
	hub.set("delete central address 127.0.0.1:"+port, "central address "+relay(t, port, &cut))
	dir := t.TempDir()
	slow := quick
	slow.confirm = time.Hour // the restart ends the trial, not the timer
	a := startWith(t, dir, &machine{applied: func(r render.Rendered) {
		for _, f := range r.Files {
			if strings.Contains(f.Content, "one.example") {
				cut.Store(true)
			}
		}
	}}, slow)
	a.join(hub, "a")
	a.set("delete dns domain")
	d := a.engine.Draft()
	d.Config.System.Hostname = "edited"
	if _, err := a.engine.SetDraft(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	// A default, because Guard does not bring it back if the draft lacks it.
	hub.set("central shared all all on-conflict local config dns domain one.example")
	eventually(t, "on trial", func() bool { _, v := a.engine.Running(); return v.ConfirmBy != nil })
	if a.engine.Draft().Config.Dns.Domain != nil {
		t.Error("the draft has a change that is only on trial")
	}
	a.stop()

	e, err := engine.Open(dir, &machine{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.View().Dns.Domain != nil || e.Draft().Config.Dns.Domain != nil {
		t.Error("a bundle that was not confirmed survived the restart")
	}
	cut.Store(false)
	a = start(t, dir, &machine{})
	a.domain("one.example")
	a.kept()
	d = a.engine.Draft()
	if model.Str(d.Config.Dns.Domain) != "one.example" || d.Config.System.Hostname != "edited" {
		t.Errorf("draft: domain %q, name %q", model.Str(d.Config.Dns.Domain), d.Config.System.Hostname)
	}
	if _, err := a.engine.Commit(context.Background(), "ann", d.Revision, "", 0, a.Guard); err != nil {
		t.Fatal(err)
	}
	if model.Str(a.config().Dns.Domain) != "one.example" {
		t.Error("the commit of the draft took the shared default away")
	}
}

func TestSharedPolicyWithASharedApp(t *testing.T) {
	hub, _ := newHub(t)
	a := start(t, t.TempDir(), &machine{})
	a.join(hub, "a")
	a.set("app erp domain old.example", "app mine domain mine.example", "system identify-apps")
	hub.set("central shared all all config app erp domain erp.example",
		"central shared all config policy no-erp from inside to outside app erp action reject")
	eventually(t, "the app", func() bool {
		c := a.config()
		return len(c.Policies) == 2 && c.Policies[0].Name == "no-erp" && slices.ContainsFunc(model.List(c.Apps), func(x api.App) bool { return x.Name == "erp" && x.Domains[0] == "erp.example" })
	})
	a.kept()
	if c := a.config(); len(*c.Apps) != 2 || !model.Bool(c.System.IdentifyApps) {
		t.Errorf("the firewall lost something of its own: %+v", *c.Apps)
	}
	// The server lets go, and the app of the firewall returns.
	hub.set("delete central shared all")
	eventually(t, "its own app", func() bool {
		c := a.config()
		return len(c.Policies) == 1 && slices.ContainsFunc(model.List(c.Apps), func(x api.App) bool { return x.Name == "erp" && x.Domains[0] == "old.example" })
	})
}

// An entry that the server gives another name is still the same one on the firewalls,
// also for what they have themselves.
func TestNewNameOnTheServer(t *testing.T) {
	hub, _ := newHub(t)
	a := start(t, t.TempDir(), &machine{})
	a.join(hub, "a")
	hub.set("central shared all all config address nas value 10.0.0.1", "central shared soft all on-conflict local config address tv value 10.0.0.2")
	eventually(t, "the addresses", func() bool { return len(a.config().Addresses) == 2 })
	a.kept()
	a.set("address both type group member nas member tv")
	d := hub.engine.Draft()
	for i := range *d.Config.Central.Shared {
		(*(*d.Config.Central.Shared)[i].Config).Addresses[0].Name += "-box"
	}
	d, err := hub.engine.SetDraft(d.Revision, d.Config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hub.engine.Commit(t.Context(), "ann", d.Revision, "", 0); err != nil {
		t.Fatal(err)
	}
	members := func() string {
		for _, x := range a.config().Addresses {
			if x.Name == "both" {
				return strings.Join(model.List(x.Members), " ")
			}
		}
		return ""
	}
	eventually(t, "the new names", func() bool { return members() == "nas-box tv-box" })
	a.kept()
	if n := len(a.config().Addresses); n != 3 {
		t.Errorf("%d addresses", n)
	}
	eventually(t, "in sync", func() bool { return hub.Status().Firewalls[0].InSync })
}

// A firewall can have got an entry while its software did not know uuids, and then
// made one of its own. It takes the one of the server before a new name comes.
func TestFirewallTakesTheUuidsOfTheServer(t *testing.T) {
	hub, _ := newHub(t)
	a := start(t, t.TempDir(), &machine{})
	a.join(hub, "a")
	hub.set("central shared all all config address nas value 10.0.0.1")
	eventually(t, "the address", func() bool { return len(a.config().Addresses) == 1 })
	a.kept()
	want := *a.config().Addresses[0].Uuid
	// As if an update had just given it another one.
	m := a.Manager
	_, err := a.engine.Change(t.Context(), "test", "", 0, func(c *model.Config) error {
		c.Addresses[0].Uuid, c.System.Hostname = model.Ptr("11111111-1111-4111-8111-111111111111"), "other"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cl := m.client
	cl.mu.Lock()
	cl.heldB.EnforcedIDs = nil
	for i := range cl.saved.Records {
		cl.saved.Records[i].Digest = cl.heldB.digest() // as earlier software wrote it
	}
	cl.mu.Unlock()
	hub.set("system hostname hub2") // it asks again
	eventually(t, "the uuid", func() bool { return *a.config().Addresses[0].Uuid == want })
}
