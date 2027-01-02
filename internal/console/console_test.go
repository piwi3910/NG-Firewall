package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func files(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func TestRecords(t *testing.T) {
	root := t.TempDir()
	m := New(root, filepath.Join(root, "run"), true)
	user := func(name string, r *api.Role) api.User { return api.User{Name: name, Role: r} }
	admin, viewer, updater := model.Ptr(api.RoleAdmin), model.Ptr(api.RoleViewer), model.Ptr(api.RoleUpdater)
	off := user("off", admin)
	off.Disabled = model.Ptr(true)
	past := user("past", admin)
	past.Expires = model.Ptr("2020-01-01T00:00:00Z")
	c := model.Config{Users: []api.User{user("admin", admin), user("root", admin), user("a@b.c", admin), user("vpn", nil), user("cluster", updater), off, past}}
	if err := m.follow(c); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "run/userdb")
	if got := files(t, dir); !slices.Equal(got, []string{"50000.user", "admin.user"}) {
		t.Errorf("records of %v", got)
	}
	var r struct {
		UserName, Shell string
		UID             int
	}
	b, _ := os.ReadFile(filepath.Join(dir, "50000.user"))
	if err := json.Unmarshal(b, &r); err != nil || r.UserName != "admin" || r.Shell != Shell || r.UID != 50000 {
		t.Errorf("%s, %v", b, err)
	}

	// A number is not used again, also not after a restart of the service.
	c.Users = []api.User{user("ann", viewer)}
	m = New(root, filepath.Join(root, "run"), true)
	if err := m.follow(c); err != nil {
		t.Fatal(err)
	}
	if got := files(t, dir); !slices.Equal(got, []string{"50001.user", "ann.user"}) || m.byID(50000) != "" || m.byID(50001) != "ann" {
		t.Errorf("records of %v", got)
	}
}

func TestSocketKnowsWhoAsks(t *testing.T) {
	m := New("", t.TempDir(), true)
	m.ids, m.users = map[string]int{"ann": os.Getuid()}, map[string]bool{"ann": true}
	path := filepath.Join(m.run, Socket)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{ConnContext: peerID, Handler: m.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := From(r.Context())
		_, _ = io.WriteString(w, p.Name+" from "+p.Address)
	}))}
	go func() { _ = s.Serve(l) }()
	defer s.Close()
	c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", path)
	}}}
	get := func(from string) (int, string) {
		q, _ := http.NewRequest(http.MethodGet, "http://x/api/v1/session", nil)
		q.Header.Set(AddressHeader, from)
		a, err := c.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Body.Close()
		b, _ := io.ReadAll(a.Body)
		return a.StatusCode, string(b)
	}
	if code, body := get("10.0.0.7"); code != 200 || body != "ann from 10.0.0.7" {
		t.Error(code, body)
	}
	if _, body := get("nonsense"); body != "ann from console" {
		t.Error(body)
	}
	m.users = map[string]bool{}
	if code, _ := get(""); code != http.StatusForbidden {
		t.Error("somebody who is no user got", code)
	}
	if os.Getuid() != 0 {
		a, err := c.Post("http://x/password", "application/json", bytes.NewReader([]byte("{}")))
		if err != nil || a.StatusCode != http.StatusForbidden {
			t.Error("others than root can test passwords")
		}
	}
}
