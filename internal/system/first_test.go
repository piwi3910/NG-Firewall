package system

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Until the classifier runs, the rules decide as for an unknown app, so it has
// to be there before them.
func TestUnitsBeforeRules(t *testing.T) {
	bin, root := t.TempDir(), t.TempDir()
	calls := filepath.Join(bin, "calls")
	for name, end := range map[string]string{"systemctl": "", "nft": "exit 1\n"} { // the rest would change this machine
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho "+name+" \"$@\" >>"+calls+"\n"+end), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	r := render.Rendered{
		Ruleset: func([]string) string { return "" },
		Files:   map[string]render.File{render.AppsFile: {Content: "[]\n", Mode: 0o644}},
		Units: []render.Unit{
			{Name: "other.service"},
			{Name: "apps.service", Files: []string{render.AppsFile}, Reload: true, First: true},
		},
	}
	s := &System{Root: root, Services: true}
	apply := func(want string) {
		t.Helper()
		_ = os.Remove(calls)
		if s.Apply(context.Background(), r) == nil {
			t.Fatal("the rules did load")
		}
		if got, _ := os.ReadFile(calls); string(got) != want {
			t.Errorf("got\n%swant\n%s", got, want)
		}
	}
	apply("systemctl reload-or-restart apps.service\nnft -f -\n")
	if b, err := os.ReadFile(root + render.AppsFile); err != nil || string(b) != "[]\n" {
		t.Error("the unit started without its file", err)
	}
	apply("systemctl start apps.service\nnft -f -\n")
}
