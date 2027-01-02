package broker

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestApproval(t *testing.T) {
	w := start(t)
	key := signer(t)
	port := target(t, "server password", signer(t))
	w.commit(func(c *model.Config) {
		c.Users = append(c.Users, api.User{Name: "ann", SshKeys: &[]api.SshKey{{Name: "laptop", Key: authorized(key)}}})
		c.SshServers = &[]api.SshServer{{Name: "nas", Address: "127.0.0.1", Port: &port, Users: &[]string{"ann"}, Login: model.Ptr("root"), Password: model.Ptr("server password"), Approval: model.Ptr(true)}}
	})
	c, _, err := w.dial("ann+nas", key)
	if err != nil {
		t.Fatal(err)
	}
	// session starts one and decides about it while it waits.
	session := func(by string, d api.SshDecision) (string, int) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 100 {
				if l := *w.b.Status().Requests; len(l) == 1 {
					if l[0].User != "ann" || l[0].Server != "nas" || l[0].Command == nil || strings.Contains(*l[0].Command, "\x1b") {
						t.Errorf("request %+v", l[0])
					}
					if _, err := w.b.Decide(l[0].Id, "ann", api.SshDecision{Approve: true}); !errors.Is(err, ErrOwnRequest) {
						t.Error("somebody approved their own session", err)
					}
					if _, err := w.b.Decide(l[0].Id, by, d); err != nil {
						t.Error(err)
					}
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Error("nobody asked")
		}()
		out, code := run(t, c, "hello")
		<-done
		return out, code
	}
	if out, code := session("admin", api.SshDecision{}); code != 255 || !strings.Contains(out, "denied") {
		t.Errorf("denied: %q %d", out, code)
	}
	if out, code := session("admin", api.SshDecision{Approve: true}); code != 3 || !strings.HasSuffix(out, "hello") {
		t.Errorf("approved: %q %d", out, code)
	}
	// Once is once, and a time lets the user come back.
	if out, code := session("admin", api.SshDecision{Approve: true, Minutes: model.Ptr(5)}); code != 3 {
		t.Errorf("approved for a while: %q %d", out, code)
	}
	if out, code := run(t, c, "hello"); out != "hello" || code != 3 {
		t.Errorf("came back: %q %d", out, code)
	}
	// A request belongs to who asked.
	w.b.mu.Lock()
	clear(w.b.granted)
	w.b.mu.Unlock()
	w.b.tickets["x"] = &ticket{}
	for _, q := range []bastion.Connect{{Ticket: "x", Server: "nas", Kind: "shell", Request: "y"}, {Ticket: "none", Server: "nas", Kind: "shell"}} {
		var no *bastion.Refusal
		if a, err := w.b.connect(q); !errors.As(err, &no) || a.Address != "" {
			t.Errorf("%+v gave %+v, %v", q, a, err)
		}
	}
}

func TestTimeRanges(t *testing.T) {
	w := start(t)
	key := signer(t)
	port := target(t, "p", signer(t))
	yesterday := time.Now().AddDate(0, 0, -3).Format(time.DateOnly)
	w.commit(func(c *model.Config) {
		c.Users = append(c.Users, api.User{Name: "ann", SshKeys: &[]api.SshKey{{Name: "laptop", Key: authorized(key)}}})
		c.TimeRanges = &[]api.TimeRange{{Name: "over", Periods: []api.TimePeriod{{Name: "once", Dates: &[]string{yesterday}}}}}
		c.SshServers = &[]api.SshServer{{Name: "nas", Address: "127.0.0.1", Port: &port, Users: &[]string{"ann"}, Password: model.Ptr("p"), During: &[]string{"over"}}, {Name: "other", Address: "127.0.0.1", During: &[]string{"over"}}}
	})
	for server, want := range map[string]string{"nas": "not open to you at this time", "other": "no server"} {
		c, _, err := w.dial("ann+"+server, key)
		if err != nil {
			t.Fatal(err)
		}
		if out, code := run(t, c, ""); code != 255 || !strings.Contains(out, want) {
			t.Errorf("%s: %q %d", server, out, code)
		}
	}
	o, err := w.b.report(bastion.Report{Sessions: []bastion.Session{{SshSession: api.SshSession{Id: "a", User: "ann", Server: "nas"}}}})
	if err != nil || !strings.Contains(o.End["a"], "time") {
		t.Error(o, err)
	}
}

func TestCertificate(t *testing.T) {
	w := start(t)
	ca, err := ssh.ParsePrivateKey(w.b.state.Authority)
	if err != nil {
		t.Fatal(err)
	}
	pem, raw, err := certificate(w.b.state.Authority, "ann", "root")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.ParsePrivateKey(pem); err != nil {
		t.Fatal(err)
	}
	k, err := ssh.ParsePublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	c := k.(*ssh.Certificate)
	check := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), ca.PublicKey().Marshal()) }}
	if err := check.CheckCert("root", c); err != nil || c.KeyId != "ann" {
		t.Error(c.KeyId, err)
	}
	if check.CheckCert("admin", c) == nil {
		t.Error("the certificate is good for another account")
	}
	check.Clock = func() time.Time { return time.Now().Add(6 * time.Minute) }
	if check.CheckCert("root", c) == nil {
		t.Error("the certificate does not end")
	}
}

func TestFollow(t *testing.T) {
	w := start(t)
	name := filepath.Join(w.b.recordings, "abc.cast")
	if err := os.WriteFile(name, []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := make(chan bool, 1)
	state <- true
	live := true
	f := following{live: func() bool {
		select {
		case live = <-state:
		default:
		}
		return live
	}}
	var err error
	if f.File, err = w.b.open("abc"); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		g, _ := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0)
		_, _ = g.WriteString("two\n")
		_ = g.Close()
		state <- false
	}()
	if b, err := io.ReadAll(f); string(b) != "one\ntwo\n" || err != nil {
		t.Errorf("%q %v", b, err)
	}
	// Whoever watches can leave.
	g, err := w.b.open("abc")
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, func() { _ = g.Close() })
	if _, err := io.ReadAll(following{g, func() bool { return true }}); err == nil {
		t.Error("a closed recording goes on")
	}
}

func TestJoin(t *testing.T) {
	w := start(t)
	key := signer(t)
	port := target(t, "server password", signer(t))
	w.commit(func(c *model.Config) {
		c.Users = append(c.Users, api.User{Name: "ann", SshKeys: &[]api.SshKey{{Name: "laptop", Key: authorized(key)}}})
		c.SshServers = &[]api.SshServer{{Name: "nas", Address: "127.0.0.1", Port: &port, Users: &[]string{"ann"}, Login: model.Ptr("root"), Password: model.Ptr("server password"), Record: model.Ptr(true)}}
	})
	c, _, err := w.dial("ann+nas", key)
	if err != nil {
		t.Fatal(err)
	}
	// open starts a shell and waits until the control service knows it.
	open := func(screen bool) (string, io.Reader) {
		t.Helper()
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		if screen {
			if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.StdinPipe(); err != nil {
			t.Fatal(err)
		}
		r, w2 := io.Pipe()
		s.Stdout, s.Stderr = w2, w2
		if err := s.Shell(); err != nil {
			t.Fatal(err)
		}
		for range 100 {
			w.b.mu.Lock()
			now := w.b.reports[0].sessions
			w.b.mu.Unlock()
			for _, x := range now {
				if x.Screen == screen {
					return x.Id, r
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the session is not known")
		return "", nil
	}
	hidden, _ := open(false)
	if _, err := w.b.Type(hidden, "root", "x"); !errors.Is(err, ErrNoScreen) {
		t.Error("joined a session without a screen", err)
	}
	if _, err := w.b.Type("none", "root", "x"); !errors.Is(err, ErrNotFound) {
		t.Error("joined nothing", err)
	}
	id, screen := open(true)
	if about, err := w.b.Type(id, "root", "who"); about != "ann on nas" || err != nil {
		t.Error(about, err)
	}
	if about, err := w.b.Type(id, "root", "ami\n"); about != "" || err != nil {
		t.Error("the second time is in the audit record too", about, err)
	}
	got := ""
	for b := make([]byte, 100); !strings.Contains(got, "whoami"); {
		n, err := screen.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		got += string(b[:n])
	}
	if strings.Count(got, "[root, an administrator of the firewall, joins") != 1 {
		t.Errorf("the user sees %q", got)
	}
}
