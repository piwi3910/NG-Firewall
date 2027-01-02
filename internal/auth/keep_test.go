package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestSessionsStayWhenTheServiceRestarts(t *testing.T) {
	a := start(t, api.Provider{Name: "company", Type: api.ProviderTypeOidc, Issuer: model.Ptr("https://login.example.com"), ClientId: model.Ptr("x"), ClientSecret: model.Ptr("y")}, nil)
	file := filepath.Join(t.TempDir(), "sessions.json")
	a.Keep(file)
	stays, _ := a.Open("192.168.1.5", Login{User: "admin"})
	outside, _ := a.Open("192.168.1.6", Login{User: "guest@example.com", Provider: "company", Groups: []string{"it"}})
	ended, _ := a.Open("192.168.1.7", Login{User: "admin"})
	a.Close(ended)

	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), stays) || strings.Contains(string(b), hash) {
		t.Error("the file has a token or a password")
	}
	if i, _ := os.Stat(file); i.Mode().Perm() != 0o600 {
		t.Error("others can read the file:", i.Mode())
	}

	next := New(a.engine)
	next.Keep(file)
	if c, ok := next.Lookup(stays); !ok || c.Name != "admin" {
		t.Error("the session ended")
	}
	if c, ok := next.Lookup(outside); !ok || c.Provider != "company" {
		t.Error("the session of an outside service ended")
	}
	if _, ok := next.Lookup(ended); ok {
		t.Error("a session that was closed is back")
	}
}
