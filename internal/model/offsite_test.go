package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestBackupPlaces(t *testing.T) {
	q := Ptr[string]
	nas := func(kind string, change func(*api.BackupPlace)) api.BackupPlace {
		b := api.BackupPlace{Name: "x", Type: api.BackupPlaceType(kind), Server: q("nas.example.com"), Username: q("fw"), FilePassword: q("a long password")}
		switch kind {
		case "smb":
			b.Share = q("Back ups$")
		case "nfs":
			b.Share, b.Username = q("/volume1/backups"), nil
		case "google-drive", "onedrive", "dropbox":
			b.Server, b.Username, b.ClientId, b.ClientSecret, b.Token = nil, nil, q("123-abc.apps.googleusercontent.com"), q("s"), nil
			b.Token = q(SignInToken(b, "t"))
		}
		if change != nil {
			change(&b)
		}
		return b
	}
	for _, x := range []struct {
		kind, path string
		change     func(*api.BackupPlace)
	}{
		{"ftps", "", nil}, {"ftp", "", nil}, {"smb", "", nil}, {"nfs", "", nil}, {"google-drive", "", nil}, {"onedrive", "", nil}, {"dropbox", "", nil},
		{"ftps", "", func(b *api.BackupPlace) { b.Server = q("[2001:db8::1]:990") }},
		{"nfs", "", func(b *api.BackupPlace) { b.Server = q("2001:db8::1") }},
		{"onedrive", "", func(b *api.BackupPlace) {
			b.Tenant = q("3f1c9a70-52de-4b8e-a1d7-08c6f2b94e13")
			b.Token = q(SignInToken(*b, "t"))
		}},
		{"onedrive", "token", func(b *api.BackupPlace) { b.Tenant = q("3f1c9a70-52de-4b8e-a1d7-08c6f2b94e13") }},
		{"dropbox", "token", func(b *api.BackupPlace) { b.ClientId = q("another") }},
		{"ftp", "server", func(b *api.BackupPlace) { b.Server = q("ftp://nas") }},
		{"ftp", "username", func(b *api.BackupPlace) { b.Username = nil }},
		{"smb", "share", func(b *api.BackupPlace) { b.Share = q(`\\nas\backups`) }},
		{"smb", "share", func(b *api.BackupPlace) { b.Share = nil }},
		{"nfs", "share", func(b *api.BackupPlace) { b.Share = q("backups") }},
		{"nfs", "server", func(b *api.BackupPlace) { b.Server = q("nas:2049") }},
		{"google-drive", "clientId,token", func(b *api.BackupPlace) { b.ClientId = nil }},
		{"google-drive", "clientSecret", func(b *api.BackupPlace) { b.ClientSecret = nil }},
		{"onedrive", "tenant,token", func(b *api.BackupPlace) { b.Tenant = q("a/../b") }},
		{"dropbox", "token", func(b *api.BackupPlace) { b.Token = nil }},
	} {
		c := Config{System: api.System{Hostname: "fw"}, Backups: &[]api.BackupPlace{nas(x.kind, x.change)}}
		Normalize(&c)
		var got []string
		for _, p := range Validate(c) {
			if p.Path[0] == "backups" {
				got = append(got, strings.Join(p.Path[2:], "/"))
			}
		}
		if strings.Join(got, ",") != x.path {
			t.Errorf("%s: problems at %q, not at %q", x.kind, got, x.path)
		}
	}
}
