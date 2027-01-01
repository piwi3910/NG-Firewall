package platform

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/model"
)

func TestDataFollowsTheName(t *testing.T) {
	dir := t.TempDir()
	put := func(name string) {
		if err := os.MkdirAll(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "x"), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	is := func(name, want string) {
		t.Helper()
		if b, _ := os.ReadFile(filepath.Join(dir, name, "x")); string(b) != want {
			t.Errorf("%s has the data of %q, want %q", name, b, want)
		}
	}
	put("wiki")
	put("docs") // left behind by a container that is gone
	rs := []model.Renamed{{Collection: "containers", From: "wiki", To: "docs"}, {Collection: "containers", From: "empty", To: "void"}, {Collection: "zones", From: "docs", To: "x"}}
	if err := moveVolumes(dir, rs); err != nil {
		t.Fatal(err)
	}
	is("docs", "wiki")
	is("wiki", "docs")
	if err := moveVolumes(dir, model.Back(rs)); err != nil {
		t.Fatal(err)
	}
	is("wiki", "wiki")
	is("docs", "docs")

	// One takes the name of the other, and something is left where that goes.
	put("old")
	rs = []model.Renamed{{Collection: "containers", From: "wiki", To: "docs"}, {Collection: "containers", From: "docs", To: "old"}}
	if err := moveVolumes(dir, rs); err != nil {
		t.Fatal(err)
	}
	is("docs", "wiki")
	is("old", "docs")
	is("wiki", "old")
	if err := moveVolumes(dir, model.Back(rs)); err != nil {
		t.Fatal(err)
	}
	is("wiki", "wiki")
	is("docs", "docs")
	is("old", "old")
}
