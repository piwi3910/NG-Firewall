package certs

import (
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// later lets a new configuration settle and the requests end.
func later() {
	time.Sleep(settle + time.Second)
	synctest.Wait()
}

type fake struct {
	mu    sync.Mutex
	calls []Request
	err   error
}

func (f *fake) Obtain(_ context.Context, r Request) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r)
	if f.err != nil {
		return nil, f.err
	}
	return SelfSigned("Test Authority", r.Cert.Domains)
}
func (f *fake) RenewNow(context.Context, Request, *x509.Certificate) bool { return false }

func (f *fake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func config(domains ...string) model.Config {
	return model.Config{
		System:       api.System{Certificate: model.Ptr("web")},
		Certificates: &[]api.Certificate{{Name: "web", Domains: domains, Challenge: "http", Zone: model.Ptr("outside")}},
	}
}

func TestIssueRenewAndGoBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		f, changed := &fake{}, 0
		dir := t.TempDir()
		m := New(dir, f, func() { changed++ })
		a, b := config("a.example.com"), config("b.example.com")
		if err := m.Prepare(a); err != nil {
			t.Fatal(err)
		}
		m.Running(a)
		if s := m.Status(a)[0]; s.State != "waiting" || s.SelfSigned == nil || m.Web() != nil {
			t.Errorf("before the first request: %+v", s)
		}
		go m.Run(ctx)
		later()
		if s := m.Status(a)[0]; s.State != "valid" || s.SelfSigned != nil || changed != 1 || m.Web() == nil {
			t.Fatalf("after it: %+v, %d changes", s, changed)
		}
		m.Running(b)
		later()
		m.Running(a)
		later()
		if n := f.count(); n != 2 {
			t.Errorf("%d requests, going back should need none", n)
		}
		// The test certificates last ten years.
		time.Sleep(6 * 365 * 24 * time.Hour)
		later()
		if n := f.count(); n != 2 {
			t.Errorf("renewed too early, %d requests", n)
		}
		time.Sleep(365 * 24 * time.Hour)
		later()
		if n := f.count(); n != 3 || f.calls[2].Old == nil {
			t.Errorf("not renewed, %d requests", n)
		}
		if err := m.Renew("web"); err != nil {
			t.Fatal(err)
		}
		later()
		if n := f.count(); n != 4 {
			t.Errorf("not renewed when asked, %d requests", n)
		}
		if err := m.Renew("nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("got %v", err)
		}
		stop()
		later()
	})
}

func TestFailuresWaitLongerAndSurviveARestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		f := &fake{err: errors.New("no route")}
		dir := t.TempDir()
		m := New(dir, f, func() {})
		c := config("a.example.com")
		m.Running(c)
		go m.Run(ctx)
		time.Sleep(24 * time.Hour)
		later()
		if n := f.count(); n < 6 || n > 8 {
			t.Errorf("%d requests in a day", n)
		}
		s := m.Status(c)[0]
		if s.State != "failed" || s.Error == nil || *s.Error != "no route" || s.Next == nil {
			t.Errorf("status: %+v", s)
		}
		stop()
		later()

		ctx, stop = context.WithCancel(t.Context())
		defer stop()
		before := f.count()
		m = New(dir, f, func() {})
		m.Running(c)
		go m.Run(ctx)
		later()
		if n := f.count(); n != before {
			t.Error("a restart repeated a request that just failed")
		}
		// A changed setting is tried at once.
		f.mu.Lock()
		f.err = nil
		f.mu.Unlock()
		(*c.Certificates)[0].Zone = model.Ptr("other")
		m.Running(c)
		later()
		if s := m.Status(c)[0]; s.State != "valid" || s.Error != nil {
			t.Errorf("status: %+v", s)
		}
		stop()
		later()
	})
}

func TestPruneKeepsWhatIsValid(t *testing.T) {
	dir := t.TempDir()
	m := New(dir, &fake{}, func() {})
	if err := m.Prepare(config("old.example.com")); err != nil {
		t.Fatal(err)
	}
	m.Running(config("new.example.com"))
	m.prune()
	if files, _ := filepath.Glob(filepath.Join(dir, "*.pem")); len(files) != 1 {
		t.Errorf("%d files, the unused stand-in should be gone", len(files))
	}
}
