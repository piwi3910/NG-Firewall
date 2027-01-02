package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/audit"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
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

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// target is an SSH server that runs "echo" and accepts one password.
func target(t *testing.T, password string, keys ...ssh.Signer) int {
	t.Helper()
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) != password {
			return nil, io.EOF
		}
		return nil, nil
	}}
	for _, k := range keys {
		config.AddHostKey(k)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, channels, requests, err := ssh.NewServerConn(raw, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for nc := range channels {
					ch, rs, _ := nc.Accept()
					go func() {
						for r := range rs {
							_ = r.Reply(true, nil)
							if r.Type == "exec" || r.Type == "shell" {
								go func() {
									_, _ = io.Copy(ch, ch)
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 3})
									_ = ch.Close()
								}()
							}
						}
					}()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

type world struct {
	*testing.T
	e       *engine.Engine
	b       *Broker
	address string
}

func (w *world) commit(f func(*model.Config)) {
	w.Helper()
	c, _ := w.e.Running()
	f(&c)
	d, err := w.e.SetDraft(w.e.Draft().Revision, c)
	if err != nil {
		w.Fatal(err)
	}
	if _, err := w.e.Commit(w.Context(), "test", d.Revision, "", 0); err != nil {
		w.Fatal(err, d.Problems)
	}
}

func start(t *testing.T) *world {
	t.Helper()
	dir := t.TempDir()
	b := New(dir, dir, filepath.Join(dir, "recordings"))
	if err := os.Mkdir(b.recordings, 0o700); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(dir, nothing{}, func() model.Config { return engine.FirstConfig([]string{"a0", "b0"}) }, b)
	if err != nil {
		t.Fatal(err)
	}
	a := auth.New(e)
	b.Use(e.View, a, audit.New(filepath.Join(dir, "audit.jsonl")))
	w := &world{T: t, e: e, b: b}
	w.commit(func(c *model.Config) {
		c.Users[0].Password = model.Ptr("the first password")
		c.Bastion = &api.Bastion{Enabled: model.Ptr(true), From: &[]string{"inside"}}
	})
	s, err := bastion.New(b.socket, b.recordings)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.address = l.Addr().String()
	served := make(chan struct{})
	go func() { defer close(served); _ = s.Serve(t.Context(), l) }()
	// Its last report still writes to the audit log in dir.
	t.Cleanup(func() {
		<-served
		if err := b.server.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return w
}

// dial signs in, answering questions in order.
func (w *world) dial(user string, key ssh.Signer, answers ...string) (*ssh.Client, []string, error) {
	var asked []string
	methods := []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, instruction string, questions []string, _ []bool) ([]string, error) {
		if instruction != "" {
			asked = append(asked, instruction)
		}
		out := []string{}
		for _, q := range questions {
			asked = append(asked, q)
			if len(answers) == 0 {
				return nil, io.EOF
			}
			out, answers = append(out, answers[0]), answers[1:]
		}
		return out, nil
	})}
	if key != nil {
		methods = append([]ssh.AuthMethod{ssh.PublicKeys(key)}, methods...)
	}
	c, err := ssh.Dial("tcp", w.address, &ssh.ClientConfig{User: user, Auth: methods, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err == nil {
		w.Cleanup(func() { c.Close() })
	}
	return c, asked, err
}

func run(t *testing.T, c *ssh.Client, input string) (string, int) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	s.Stdin = strings.NewReader(input)
	out, err := s.CombinedOutput("echo \x1b[31m")
	code := 0
	if x, ok := err.(*ssh.ExitError); ok {
		code = x.ExitStatus()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

func authorized(k ssh.Signer) string { return line(k.PublicKey()) }

func TestSignIn(t *testing.T) {
	w := start(t)
	key, other := signer(t), signer(t)
	secret := passwd.NewSecret()
	w.commit(func(c *model.Config) {
		c.Users = append(c.Users,
			api.User{Name: "ann", Password: model.Ptr("a long password"), SshKeys: &[]api.SshKey{{Name: "laptop", Key: authorized(key)}}},
			api.User{Name: "off", Disabled: model.Ptr(true), SshKeys: &[]api.SshKey{{Name: "laptop", Key: authorized(other)}}})
	})
	ok := func(want bool, user string, key ssh.Signer, answers ...string) []string {
		t.Helper()
		_, asked, err := w.dial(user, key, answers...)
		if (err == nil) != want {
			t.Fatalf("%s signed in: %v, want %v", user, err == nil, want)
		}
		return asked
	}
	ok(true, "ann", nil, "a long password")
	ok(false, "ann", nil, "a wrong password")
	ok(false, "nobody", nil, "a long password")
	ok(true, "ann", key)
	ok(false, "ann", other)
	ok(false, "nobody", key)
	ok(false, "off", other)

	// With a second factor, neither a password nor a key is enough.
	if err := w.e.EditUser("ann", func(u *api.User) error { u.TwoFactor = &secret; return nil }); err != nil {
		t.Fatal(err)
	}
	ok(false, "ann", key)
	ok(false, "ann", nil, "a long password")
	code := func(ahead time.Duration) string { return passwd.Code(secret, time.Now().Add(ahead)) }
	now := code(0)
	if asked := ok(true, "ann", key, now); len(asked) != 1 || !strings.HasPrefix(asked[0], "Code") {
		t.Errorf("asked %q", asked)
	}
	ok(false, "ann", nil, "a long password", now) // used already
	ok(true, "ann", nil, "a long password", code(30*time.Second))

	w.commit(func(c *model.Config) {
		c.SignIn.RequireTwoFactor = model.Ptr(true)
		c.Users = append(c.Users, api.User{Name: "eve", Password: model.Ptr("a long password")})
	})
	if asked := ok(false, "eve", nil, "a long password"); !strings.Contains(strings.Join(asked, " "), "second factor") {
		t.Errorf("no reason given: %q", asked)
	}
}

func TestServers(t *testing.T) {
	w := start(t)
	key, first, second := signer(t), signer(t), signer(t)
	port := target(t, "server password", first)
	w.commit(func(c *model.Config) {
		c.Users = append(c.Users, api.User{Name: "ann", SshKeys: &[]api.SshKey{{Name: "laptop", Key: authorized(key)}}})
		c.SshServers = &[]api.SshServer{
			{Name: "nas", Address: "127.0.0.1", Port: &port, Users: &[]string{"ann"}, Login: model.Ptr("root"), Password: model.Ptr("server password"), Record: model.Ptr(true)},
			{Name: "secret", Address: "127.0.0.1", Port: &port, Users: &[]string{"admin"}},
			{Name: "tunnel", Address: "127.0.0.1", Port: &port, Users: &[]string{"ann"}, Tunnel: model.Ptr(true)},
		}
	})
	dial := func(user string) *ssh.Client {
		t.Helper()
		c, _, err := w.dial(user, key)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := dial("ann+nas")
	if out, code := run(t, c, "hello"); out != "hello" || code != 3 {
		t.Errorf("got %q and %d", out, code)
	}
	// Big input arrives whole, and is recorded in part only.
	big := strings.Repeat("0123456789abcdef", 200_000)
	if out, _ := run(t, c, big); out != big {
		t.Errorf("%d of %d bytes came back", len(out), len(big))
	}
	recordings, err := w.b.Recordings()
	if err != nil || len(recordings) != 2 {
		t.Fatal(recordings, err)
	}
	for _, r := range recordings {
		if r.User != "ann" || r.Server != "nas" || r.Size > 3<<20 || strings.Contains(*r.Command, "\x1b") {
			t.Errorf("recording %+v", r)
		}
		f, _, err := w.b.Recording(r.Id)
		if err != nil {
			t.Fatal(err)
		}
		d := json.NewDecoder(f)
		var h bastion.Header
		if err := d.Decode(&h); err != nil || h.Version != 2 {
			t.Error("header", h, err)
		}
		for d.More() {
			var line []any
			if err := d.Decode(&line); err != nil || len(line) != 3 {
				t.Fatal("line", line, err)
			}
		}
		f.Close()
	}
	for _, id := range []string{"../bastion", "x"} {
		if _, _, err := w.b.Recording(id); err != ErrNotFound {
			t.Errorf("%s: %v", id, err)
		}
	}

	refused := func(user, why string) {
		t.Helper()
		if out, code := run(t, dial(user), ""); code != 255 || !strings.Contains(out, why) {
			t.Errorf("%s got %q and %d", user, out, code)
		}
	}
	refused("ann+secret", "no server")
	refused("ann+missing", "no server")
	refused("ann", "ann+nas")
	s, err := dial("ann").NewSession()
	if err != nil {
		t.Fatal(err)
	}
	s.Stdin = strings.NewReader("9\rnas\rtyped ahead")
	out, _ := s.StdoutPipe()
	if err := errors.Join(s.RequestPty("xterm", 24, 80, nil), s.Shell()); err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(out)
	if got := string(text); !strings.Contains(got, "1  nas") || strings.Contains(got, "secret") || !strings.Contains(got, `no server "9"`) || !strings.HasSuffix(got, "typed ahead") {
		t.Errorf("the list gave %q", got)
	}

	refused("ann+tunnel", "does not accept the account")

	// Tunnels go only to servers that allow them.
	tun := func(address string) error {
		conn, err := c.Dial("tcp", address)
		if err == nil {
			conn.Close()
		}
		return err
	}
	own := net.JoinHostPort("127.0.0.1", "1")
	if tun("tunnel:22") != nil || tun("nas:22") == nil || tun("secret:22") == nil || tun(own) == nil || tun(w.address) == nil {
		t.Error("wrong tunnels")
	}

	// A server that shows another key is refused until the old one is forgotten.
	again := target(t, "server password", second)
	known := w.b.state.Known["nas"]
	w.b.mu.Lock()
	w.b.state.Known["nas"] = hostKey{net.JoinHostPort("127.0.0.1", strconv.Itoa(again)), known.Key}
	w.b.mu.Unlock()
	w.commit(func(c *model.Config) { (*c.SshServers)[0].Port = &again })
	refused("ann+nas", "another key")
	if err := w.b.Forget("nas"); err != nil {
		t.Fatal(err)
	}
	if out, _ := run(t, dial("ann+nas"), "hello"); out != "hello" {
		t.Errorf("got %q", out)
	}
	w.commit(func(c *model.Config) { (*c.SshServers)[0].HostKey = model.Ptr(authorized(first)) })
	refused("ann+nas", "another key")
}

func TestPrune(t *testing.T) {
	w := start(t)
	old, fresh := filepath.Join(w.b.recordings, "old.cast"), filepath.Join(w.b.recordings, "new.cast")
	for _, f := range []string{old, fresh} {
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().AddDate(0, 0, -91)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	// Links from a bastion that somebody broke into lead nowhere.
	if err := os.Symlink(w.b.path, filepath.Join(w.b.recordings, "link.cast")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.b.Recording("link"); err == nil {
		t.Error("followed a link")
	}
	if err := w.b.prune(time.Now().AddDate(0, 0, -90)); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(w.b.recordings)
	var left []string
	for _, e := range es {
		left = append(left, e.Name())
	}
	if !slices.Equal(left, []string{"link.cast", "new.cast"}) {
		t.Errorf("left %v", left)
	}
}
