package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsproviders"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestOnlyTheAuthorityGetsTheProof(t *testing.T) {
	p := &TLSChallenge{Address: "127.0.0.1:0"}
	if err := p.Present(t.Context(), "www.example.com", "token", "proof"); err != nil {
		t.Fatal(err)
	}
	ask := func(name string, protocols ...string) (*tls.Config, error) {
		return p.Config(&tls.ClientHelloInfo{ServerName: name, SupportedProtos: protocols})
	}
	if c, err := ask("WWW.example.com", "acme-tls/1"); err != nil || c == nil || len(c.Certificates) != 1 {
		t.Errorf("the authority gets %v, %v", c, err)
	}
	if c, err := ask("www.example.com", "h2", "http/1.1"); c != nil || err != nil {
		t.Errorf("a browser gets %v, %v", c, err)
	}
	if _, err := ask("other.example.com", "acme-tls/1"); err == nil {
		t.Error("another name gets a proof")
	}
	if err := p.CleanUp(t.Context(), "www.example.com", "", ""); err != nil || p.stop != nil {
		t.Errorf("it goes on listening: %v", err)
	}
}

func TestSettingsReachTheProvider(t *testing.T) {
	get := func(a api.DnsAccount) (map[string]string, map[string]string) {
		p, ok := dnsproviders.Find(a.Provider)
		if !ok {
			t.Fatalf("no provider %s", a.Provider)
		}
		return proofEnv(a, p)
	}
	if env, _ := get(api.DnsAccount{Provider: "gandi", Token: model.Ptr("t")}); env["GANDIV5_PERSONAL_ACCESS_TOKEN"] != "t" {
		t.Errorf("gandi: %v", env)
	}
	if env, _ := get(api.DnsAccount{Provider: "rfc2136", Token: model.Ptr("t"), Server: model.Ptr("2001:db8::1"), KeyName: model.Ptr("k")}); env["DNSUPDATE_NAMESERVER"] != "[2001:db8::1]:53" || env["DNSUPDATE_TSIG_SECRET"] != "t" || env["DNSUPDATE_TSIG_KEY"] != "k" || env["DNSUPDATE_TSIG_ALGORITHM"] != "hmac-sha256." {
		t.Errorf("rfc2136: %v", env)
	}
	env, files := get(api.DnsAccount{Provider: "transip", Settings: &[]api.DnsAccountSetting{{Name: "transip-account-name", Value: model.Ptr("me")}, {Name: "transip-private-key-path", Secret: model.Ptr("KEY")}}})
	if env["TRANSIP_ACCOUNT_NAME"] != "me" || files["TRANSIP_PRIVATE_KEY_PATH"] != "KEY" || env["TRANSIP_PRIVATE_KEY_PATH"] != "" {
		t.Errorf("transip: %v %v", env, files)
	}
}

// The program that talks to providers, replaced by a script.
func TestProgramForProviders(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	os.Chmod(filepath.Dir(dir), 0o755)
	program := filepath.Join(dir, "proof")
	script := `#!/bin/sh
[ -z "$SECRET_OF_KVGUARDD" ] || exit 3
echo '{"timeout":30,"interval":5,"sequential":7}'
read x; case "$x" in *present*one.example.com*) echo '{}';; *) exit 4;; esac
read x; echo '{"error":"the zone is locked"}'
read x; exec >&-; sleep 0.2; echo "it broke" >&2
`
	if err := os.WriteFile(program, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRET_OF_KVGUARDD", "yes")
	d, err := ACME{Dir: dir, DNSProof: program}.dnsProvider(t.Context(), api.DnsAccount{Name: "a", Provider: "cloudflare", Token: model.Ptr("t")})
	if err != nil {
		t.Fatal(err)
	}
	if timeout, interval := d.Timeout(); timeout != 2*time.Minute || interval != 5*time.Second || (inTurn{d}).Sequential() != 7*time.Second {
		t.Errorf("it waits %v, %v", timeout, interval)
	}
	if err := d.Present(t.Context(), "one.example.com", "t", "k"); err != nil {
		t.Error(err)
	}
	if err := d.Present(t.Context(), "two.example.com", "t", "k"); err == nil || err.Error() != "the zone is locked" {
		t.Errorf("got %v", err)
	}
	if err := d.CleanUp(t.Context(), "one.example.com", "t", "k"); err == nil || !strings.Contains(err.Error(), "it broke") {
		t.Errorf("got %v", err)
	}
	d.Close()
	if _, err := os.Stat(d.dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("the secrets stay on the disk")
	}
}

func TestUploadedCertificate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		b, err := SelfSigned("Example", []string{"own.example.com"}) // for ten years
		if err != nil {
			t.Fatal(err)
		}
		c := config()
		(*c.Certificates)[0] = api.Certificate{Name: "web", Challenge: "upload", Chain: model.Ptr(string(b)), Key: model.Ptr(string(b))}
		f, dir := &fake{}, t.TempDir()
		m := New(dir, f, func() {})
		if err := m.Prepare(c); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, model.CertificateID(c, (*c.Certificates)[0])+".pem")); err != nil {
			t.Error(err)
		}
		var said []string
		events.Subscribe(func(e events.Event) {
			if e.Kind == "certificate-expires" {
				said = append(said, e.Text)
			}
		})
		m.Running(c)
		go m.Run(ctx)
		later()
		if s := m.Status(c)[0]; s.State != "valid" || s.Uploaded == nil || s.Next != nil || len(s.Domains) != 1 || m.Web() == nil {
			t.Errorf("%+v", s)
		}
		if err := m.Renew("web"); !errors.Is(err, ErrUploaded) {
			t.Errorf("renewing: %v", err)
		}
		leaf, _ := x509.ParseCertificate(m.Web().Certificate[0])
		time.Sleep(time.Until(leaf.NotAfter) - 20*24*time.Hour)
		if synctest.Wait(); len(said) != 1 {
			t.Errorf("20 days before the end: %q", said)
		}
		time.Sleep(21 * 24 * time.Hour)
		synctest.Wait()
		if s := m.Status(c)[0]; s.State != "expired" || len(said) != 4 || f.count() != 0 {
			t.Errorf("after the end: %+v, %q, %d requests", s, said, f.count())
		}
	})
}
