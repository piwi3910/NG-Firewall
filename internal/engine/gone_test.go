package engine

import (
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

type cleaner struct {
	kept   int
	erased []string
}

func (c *cleaner) Prepare(model.Config) error { return nil }
func (c *cleaner) Running(model.Config)       {}
func (c *cleaner) Kept(model.Config)          { c.kept++ }
func (c *cleaner) Erase(l []Gone) {
	for _, x := range l {
		c.erased = append(c.erased, x.Name)
	}
}

// cleans returns an engine that runs the containers a and b.
func cleans(t *testing.T) (*Engine, *cleaner) {
	t.Helper()
	w := &cleaner{}
	e, err := Open(t.TempDir(), &fakeSystem{}, func() model.Config {
		c := first()
		lan := "apps"
		c.Interfaces = append(c.Interfaces, api.Interface{Name: lan, Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.50.1/24"}, Members: &[]string{}})
		c.Containers = &[]api.Container{{Name: "a", Image: "docker.io/library/a:1", Interface: lan, Address: "192.168.50.50"}, {Name: "b", Image: "docker.io/library/b:1", Interface: lan, Address: "192.168.50.51"}}
		return c
	}, w)
	if err != nil {
		t.Fatal(err)
	}
	return e, w
}

// without deletes a container in the draft.
func without(t *testing.T, e *Engine, name string, erase *[]string) api.Draft {
	t.Helper()
	d := e.Draft()
	var l []api.Container
	for _, x := range model.Containers(d.Config) {
		if x.Name != name {
			l = append(l, x)
		}
	}
	d.Config.Containers = &l
	d, err := e.SetDraftAndData(d.Revision, d.Config, erase)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func commitDraft(t *testing.T, e *Engine, confirm time.Duration) {
	t.Helper()
	if _, err := e.Commit(t.Context(), "admin", e.Draft().Revision, "", confirm); err != nil {
		t.Fatal(err)
	}
}

func TestDataGoesAfterTheConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, w := cleans(t)
		d := without(t, e, "a", &[]string{"a"})
		if !reflect.DeepEqual(model.List(d.DeleteData), []string{"a"}) {
			t.Fatal(d.DeleteData)
		}
		// Nobody confirms.
		commitDraft(t, e, time.Minute)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if len(w.erased) > 0 || len(model.Containers(e.View())) != 2 {
			t.Fatal("deleted although the commit went back", w.erased)
		}
		// The draft still says it. Another edit does not lose it.
		rename(t, e, "edge")
		commitDraft(t, e, time.Minute)
		if len(w.erased) > 0 {
			t.Fatal("deleted before the confirmation")
		}
		if c := e.Base(); len(model.Containers(c)) != 2 {
			t.Error("the version to go back to has lost it")
		}
		if !reflect.DeepEqual(model.List(e.Draft().DeleteData), []string{"a"}) {
			t.Error("nothing tells what the confirmation deletes")
		}
		kept := w.kept
		if _, err := e.Confirm(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(w.erased, []string{"a"}) || w.kept != kept+1 || e.Draft().DeleteData != nil {
			t.Error(w, e.Draft().DeleteData)
		}
	})
}

func TestDataStaysUnlessSomebodySaysSo(t *testing.T) {
	e, w := cleans(t)
	without(t, e, "a", nil)
	commitDraft(t, e, 0)
	if len(w.erased) > 0 {
		t.Error("nobody asked for it")
	}
	// Discarding forgets the wish.
	without(t, e, "b", &[]string{"b"})
	if d, err := e.Discard(); err != nil || d.DeleteData != nil {
		t.Error(d.DeleteData, err)
	}
	without(t, e, "b", nil)
	without(t, e, "b", &[]string{"b"})
	// Somebody changes their mind between the commit and the confirmation.
	commitDraft(t, e, time.Minute)
	without(t, e, "b", &[]string{})
	if _, err := e.Confirm(); err != nil {
		t.Fatal(err)
	}
	if len(w.erased) > 0 {
		t.Error(w.erased)
	}
}

// Its data has the name of the running configuration, whatever the draft calls it.
func TestDataOfWhatTheDraftRenamed(t *testing.T) {
	e, w := cleans(t)
	d := e.Draft()
	(*d.Config.Containers)[0].Name = "new"
	if _, err := e.SetDraft(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	without(t, e, "new", &[]string{"new"})
	commitDraft(t, e, 0)
	if !reflect.DeepEqual(w.erased, []string{"a"}) {
		t.Error(w.erased)
	}
}
