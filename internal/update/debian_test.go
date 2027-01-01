package update

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestReadUpgrade(t *testing.T) {
	got, err := readUpgrade(`NOTE: This is only a simulation!
Remv linux-image-6.12.57+deb13-amd64 [6.12.57-1]
Inst libssl3t64 [3.5.4-1~deb13u1] (3.5.4-1~deb13u2 Debian-Security:13/stable-security [amd64])
Inst linux-image-6.12.63+deb13-amd64 (6.12.63-1 Debian:13.3/stable [amd64])
Inst base-files [13.8+deb13u2] (13.8+deb13u3 Debian:13.3/stable [amd64]) []
Inst kvguard [1] (2 localhost [amd64])
Conf libssl3t64 (3.5.4-1~deb13u2 Debian-Security:13/stable-security [amd64])
`)
	want := []Package{
		{Name: "base-files", From: "13.8+deb13u2", To: "13.8+deb13u3"},
		{Name: "libssl3t64", From: "3.5.4-1~deb13u1", To: "3.5.4-1~deb13u2", Security: true},
		{Name: "linux-image-6.12.63+deb13-amd64", To: "6.12.63-1"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err := readUpgrade("Remv kvguard-ips [1.0]\n"); err == nil {
		t.Error("Debian can take away a module")
	}
}

func TestReadBytes(t *testing.T) {
	if n := readBytes("'https://deb.debian.org/debian/pool/a.deb' a_1_amd64.deb 1000 SHA256:ab\n'https://deb.debian.org/debian/pool/b.deb' b_1_amd64.deb 234 SHA256:cd\n"); n != 1234 {
		t.Error(n)
	}
}

func TestShorten(t *testing.T) {
	if s := shorten("apt-get: exit status 100: E: Failed to fetch https://x  No address\nE: Some files failed"); s != "Failed to fetch https://x  No address" {
		t.Error(s)
	}
}

func TestDebianDue(t *testing.T) {
	now := time.Now()
	d := Debian{Packages: []Package{{Name: "a", To: "2"}}, Since: now.Add(-8 * 24 * time.Hour)}
	if d.due(now) {
		t.Error("a week is enough without security fixes")
	}
	if !d.due(now.Add(30 * 24 * time.Hour)) {
		t.Error("it waits forever")
	}
	d.Packages[0].Security = true
	if !d.due(now) || (Debian{}).due(now) {
		t.Error("security fixes wait for a month, or nothing is due")
	}
}

func TestBesides(t *testing.T) {
	d := Debian{Packages: []Package{{Name: "a", To: "2"}, {Name: "b", To: "3"}}}
	if got := d.besides(&System{Debian: []Package{{Name: "a", To: "2"}, {Name: "b", To: "2"}}}); len(got) != 1 || got[0].Name != "b" {
		t.Error(got)
	}
	if len(d.besides(nil)) != 2 {
		t.Error("nothing waits, but something is missing")
	}
}

func TestModuleManifest(t *testing.T) {
	good := Manifest{Format: format, Product: moduleProduct, Version: "1.0.0+m1", Install: []string{"kvguard-ips"}, Module: "ips", For: "1.0.0"}
	if err := good.check(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Manifest){
		"other package": func(m *Manifest) { m.Install = []string{"kvguard"} },
		"no module":     func(m *Manifest) { m.Module = "" },
		"as firewall":   func(m *Manifest) { m.Product = product },
		"for nothing":   func(m *Manifest) { m.For = "" },
	} {
		m := good
		change(&m)
		if m.check() == nil {
			t.Error(name)
		}
	}
	if good.suits("1.0.0") != nil || good.suits("1.0.1") == nil {
		t.Error("it is for one version")
	}
}

func TestLastPackage(t *testing.T) {
	dir := t.TempDir()
	if got := lastPackage(dir); !got.IsZero() {
		t.Errorf("without packages: %v", got)
	}
	day := time.Date(2027, 1, 1, 3, 13, 0, 0, time.UTC)
	for name, at := range map[string]time.Time{
		"zstd.list": day, "locales.list": day.AddDate(0, -1, 0),
		// Our own packages say nothing about Debian, and neither do other files.
		"kvguard.list": day.AddDate(0, 0, 1), "kvguard-ips.list": day.AddDate(0, 0, 1), "zstd.md5sums": day.AddDate(0, 0, 1),
	} {
		f := filepath.Join(dir, name)
		if err := errors.Join(os.WriteFile(f, nil, 0o600), os.Chtimes(f, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	if got := lastPackage(dir); !got.Equal(day) {
		t.Errorf("got %v, want %v", got, day)
	}
}
