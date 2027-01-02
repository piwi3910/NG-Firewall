package certs

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestOwnAuthorityNeedsNoRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		c := model.Config{
			Authorities: &[]api.CertificateAuthority{{Name: "home", Type: "own"}},
			Certificates: &[]api.Certificate{
				{Name: "nas", Domains: []string{"nas.home.arpa"}, Challenge: model.FromOwn, Authority: model.Ptr("home")},
				{Name: "self", Domains: []string{"10.0.0.1"}, Challenge: model.FromSelf},
				{Name: "office", Domains: []string{"vpn.example.com"}, Challenge: model.FromRequest},
			},
		}
		model.MakeSecrets(&c)
		f, changed := &fake{}, 0
		m := New(t.TempDir(), f, func() { changed++ })
		m.Running(c)
		s := m.Status(c)
		if s[0].State != "valid" || s[0].SelfSigned != nil || s[1].State != "valid" || m.Issued("nas") == nil {
			t.Errorf("there at once: %+v", s)
		}
		if s[2].State != "waiting" || s[2].SelfSigned == nil || m.Issued("office") != nil {
			t.Errorf("waits for the company: %+v", s[2])
		}
		go m.Run(ctx)
		later()
		if err := m.Renew("office"); err != ErrUploaded {
			t.Error(err)
		}
		if err := m.Revoke(ctx, "nas"); err != ErrNotRequested {
			t.Error(err)
		}
		first := m.Issued("nas").Leaf
		time.Sleep(300 * 24 * time.Hour)
		later()
		if second := m.Issued("nas").Leaf; !second.NotAfter.After(first.NotAfter) || changed != 2 || f.count() != 0 {
			t.Errorf("not signed again: %s, %s, %d changes, %d requests", first.NotAfter, second.NotAfter, changed, f.count())
		}
		// The last one ends with the authority, so making more has no use.
		time.Sleep(9*365*24*time.Hour + 100*24*time.Hour)
		later()
		n := changed
		time.Sleep(30 * 24 * time.Hour)
		later()
		if changed-n > 1 {
			t.Errorf("signed %d times shortly before the end", changed-n)
		}
		stop()
		later()
	})
}

func TestRevokeRequestsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		f := &fake{}
		m := New(t.TempDir(), f, func() {})
		m.Running(config("a.example.com"))
		if err := m.Revoke(ctx, "web"); err != ErrNotRequested {
			t.Error("a stand-in was revoked", err)
		}
		go m.Run(ctx)
		later()
		if err := m.Revoke(ctx, "web"); err != nil {
			t.Fatal(err)
		}
		later()
		if f.revoked != 1 || f.count() != 2 {
			t.Errorf("%d revoked, %d requests", f.revoked, f.count())
		}
		stop()
		later()
	})
}
