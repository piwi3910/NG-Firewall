package platform

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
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

	// Also when it comes first in the list.
	rs[0], rs[1] = rs[1], rs[0]
	if err := moveVolumes(dir, rs); err != nil {
		t.Fatal(err)
	}
	is("docs", "wiki")
	is("old", "docs")
	is("wiki", "old")
}

// Two pods swap their names while their companions get others, and back.
func TestDataOfTwoPodsFollows(t *testing.T) {
	dir := t.TempDir()
	uuid := func(n string) *string { return model.Ptr("0000000" + n + "-0000-4000-8000-000000000000") }
	pod := func(name, id, with, withID string) api.Container {
		return api.Container{Name: name, Uuid: uuid(id), Companions: &[]api.ContainerCompanion{{Name: with, Uuid: uuid(withID)}}}
	}
	file := func(container, companion string) string {
		return filepath.Join(dir, container, companionDir(companion), "x")
	}
	for _, n := range []string{"a", "b"} {
		if err := os.MkdirAll(filepath.Dir(file(n, "db")), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file(n, "db"), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	is := func(container, companion, want string) {
		t.Helper()
		if b, _ := os.ReadFile(file(container, companion)); string(b) != want {
			t.Errorf("%s/%s has the data of %q, want %q", container, companion, b, want)
		}
	}
	old := model.Config{Containers: &[]api.Container{pod("a", "1", "db", "2"), pod("b", "3", "db", "4")}}
	next := model.Config{Containers: &[]api.Container{pod("b", "1", "first", "2"), pod("a", "3", "second", "4")}}
	rs := model.Renames(old, next)
	if err := moveVolumes(dir, rs); err != nil {
		t.Fatal(err)
	}
	is("b", "first", "a")
	is("a", "second", "b")
	if err := moveVolumes(dir, model.Back(rs)); err != nil {
		t.Fatal(err)
	}
	is("a", "db", "a")
	is("b", "db", "b")
}

func TestDataOfCompanionsFollows(t *testing.T) {
	dir := t.TempDir()
	path := func(container, companion string) string {
		return filepath.Join(dir, container, companionDir(companion))
	}
	for _, n := range []string{"db", "cache"} {
		if err := os.MkdirAll(path("wiki", n), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path("wiki", n), "x"), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	is := func(container, companion, want string) {
		t.Helper()
		if b, _ := os.ReadFile(filepath.Join(path(container, companion), "x")); string(b) != want {
			t.Errorf("%s/%s has the data of %q, want %q", container, companion, b, want)
		}
	}
	old := model.Config{Containers: &[]api.Container{{Name: "wiki", Uuid: model.Ptr("00000000-0000-4000-8000-000000000000"), Companions: &[]api.ContainerCompanion{{Name: "db", Uuid: model.Ptr("00000001-0000-4000-8000-000000000000")}, {Name: "cache", Uuid: model.Ptr("00000002-0000-4000-8000-000000000000")}}}}}
	next := model.Clone(old)
	// The container gets another name, and its companions swap theirs.
	x := &(*next.Containers)[0]
	x.Name = "docs"
	(*x.Companions)[0].Name, (*x.Companions)[1].Name = "cache", "db"
	rs := model.Renames(old, next)
	if err := moveVolumes(dir, rs); err != nil {
		t.Fatal(err)
	}
	is("docs", "cache", "db")
	is("docs", "db", "cache")
	if err := moveVolumes(dir, model.Back(rs)); err != nil {
		t.Fatal(err)
	}
	is("wiki", "db", "db")
	is("wiki", "cache", "cache")
}

// When one directory cannot move, none does, and taking the names back changes nothing.
func TestDataStaysAfterAnError(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", ".renamed-b"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n, "x"), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	is := func(name, want string) {
		t.Helper()
		if b, _ := os.ReadFile(filepath.Join(dir, name, "x")); string(b) != want {
			t.Errorf("%s has the data of %q, want %q", name, b, want)
		}
	}
	m := &Manager{}
	rs := []model.Renamed{{Collection: "containers", From: "a", To: "b"}, {Collection: "containers", From: "b", To: "a"}}
	if err := m.follow(dir, rs); err == nil {
		t.Fatal("no error")
	}
	is("a", "a")
	is("b", "b")
	if err := os.RemoveAll(filepath.Join(dir, ".renamed-b")); err != nil {
		t.Fatal(err)
	}
	if err := m.follow(dir, model.Back(rs)); err != nil {
		t.Fatal(err)
	}
	is("a", "a")
	is("b", "b")
	// The next ones count again.
	if err := m.follow(dir, rs); err != nil {
		t.Fatal(err)
	}
	is("a", "b")
	is("b", "a")
}
