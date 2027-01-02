package engine

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// noModem is a machine without modems.
func noModem(c model.Config) []api.Problem {
	var out []api.Problem
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeMobile {
			out = append(out, api.Problem{Path: []string{"interfaces", i.Name}, Message: "There is no modem"})
		}
	}
	return out
}

func modem(name string) api.Interface {
	return api.Interface{Name: name, Type: api.InterfaceTypeMobile, Mode: api.InterfaceModeNone}
}

func with(t *testing.T, e *Engine, name string) api.Draft {
	t.Helper()
	d := e.Draft()
	d.Config.Interfaces = append(d.Config.Interfaces, modem(name))
	d, err := e.SetDraft(d.Revision, d.Config)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func missing(d api.Draft) int {
	if d.Missing == nil {
		return 0
	}
	return len(*d.Missing)
}

func TestHardwareThatIsNotThere(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	e := open(t, dir, &fakeSystem{})
	add := func(name string) func(c *model.Config) error {
		return func(c *model.Config) error { c.Interfaces = append(c.Interfaces, modem(name)); return nil }
	}
	with(t, e, "wwan0")
	d := e.Draft()
	if _, err := e.Commit(ctx, "ann", d.Revision, "", 0); err != nil {
		t.Fatal(err) // while the modem was there
	}
	first := e.running.Version
	backup, err := e.Backup("a long password")
	if err != nil {
		t.Fatal(err)
	}

	// It broke: other changes still work, and a second one is refused.
	e.Lacks = noModem
	if d := rename(t, e, "other"); len(d.Problems) != 0 || missing(d) != 1 {
		t.Fatalf("problems %v, missing %v", d.Problems, d.Missing)
	}
	d = with(t, e, "wwan1")
	if len(d.Problems) != 1 || !slices.Equal(d.Problems[0].Path, []string{"interfaces", "wwan1"}) || missing(d) != 1 {
		t.Fatalf("problems %v, missing %v", d.Problems, d.Missing)
	}
	var refused Problems
	if _, err := e.Commit(ctx, "ann", d.Revision, "", 0); !errors.As(err, &refused) {
		t.Fatalf("a new modem was accepted: %v", err)
	}
	if _, err := e.Change(ctx, "ann", "", 0, add("wwan2")); !errors.As(err, &refused) {
		t.Fatalf("a change with a new modem was accepted: %v", err)
	}

	// Without the setting, putting it back needs the modem again, but going back does not.
	d, _ = e.Discard()
	d.Config.Interfaces = slices.DeleteFunc(d.Config.Interfaces, func(i api.Interface) bool { return i.Type == api.InterfaceTypeMobile })
	d, err = e.SetDraft(d.Revision, d.Config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(ctx, "ann", d.Revision, "", 0); err != nil {
		t.Fatal(err)
	}
	if d := with(t, e, "wwan0"); len(d.Problems) != 1 {
		t.Fatalf("problems %v", d.Problems)
	}
	v, err := e.Version(first)
	if err != nil || len(v.Restore.Problems) != 0 || v.Restore.Missing == nil || len(*v.Restore.Missing) != 1 {
		t.Fatalf("going back: %+v %v", v.Restore, err)
	}

	// A backup brings it, also after more edits and a restart of the service.
	if _, err := e.LoadFile(backup, "a long password"); err != nil {
		t.Fatal(err)
	}
	e = open(t, dir, &fakeSystem{})
	e.Lacks = noModem
	d = rename(t, e, "restored")
	if len(d.Problems) != 0 || missing(d) != 1 {
		t.Fatalf("after a restore: problems %v, missing %v", d.Problems, d.Missing)
	}
	if _, err := e.Commit(ctx, "ann", d.Revision, "", 0); err != nil {
		t.Fatal(err)
	}
	if len(e.Missing()) != 1 {
		t.Error("the running configuration does not tell")
	}
	// The central server is not stopped by one firewall.
	if _, err := e.Take(ctx, "central server", "", 0, add("wwan3")); err != nil {
		t.Fatal(err)
	}
}
