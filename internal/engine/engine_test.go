package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

type fakeSystem struct {
	applied   []string // host name of each applied configuration
	checkErr  error
	failApply string // host name whose configuration does not apply
}

func (f *fakeSystem) Check(context.Context, render.Rendered) error { return f.checkErr }
func (f *fakeSystem) Apply(_ context.Context, r render.Rendered) error {
	f.applied = append(f.applied, r.Hostname)
	if r.Hostname == f.failApply {
		return errors.New("broken")
	}
	return nil
}
func (f *fakeSystem) Rules(context.Context, render.Rendered) error       { return nil }
func (f *fakeSystem) ApplyFiles(context.Context, render.Rendered) error  { return nil }
func (f *fakeSystem) UpdateSets(context.Context, string) error           { return nil }
func (f *fakeSystem) Elements(context.Context, string) ([]string, error) { return nil, nil }

func (f *fakeSystem) last() string { return f.applied[len(f.applied)-1] }

func first() model.Config { return FirstConfig([]string{"eth0", "eth1"}) }

func open(t *testing.T, dir string, sys System) *Engine {
	t.Helper()
	e, err := Open(dir, sys, first)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func rename(t *testing.T, e *Engine, host string) api.Draft {
	t.Helper()
	d := e.Draft()
	d.Config.System.Hostname = host
	d, err := e.SetDraft(d.Revision, d.Config)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestFirstConfigIsValid(t *testing.T) {
	for _, ports := range [][]string{{"eth0"}, {"eth0", "eth1"}, {"eth0", "eth1", "eth2"}} {
		if p := model.Validate(FirstConfig(ports)); len(p) > 0 {
			t.Errorf("%v: %v", ports, p)
		}
	}
}

func TestCommitAndHistory(t *testing.T) {
	sys := &fakeSystem{}
	e := open(t, t.TempDir(), sys)
	d := rename(t, e, "edge")
	if len(d.Changes) != 1 || *d.Changes[0].After != "edge" {
		t.Fatalf("changes: %+v", d.Changes)
	}
	v, err := e.Commit(t.Context(), "admin", d.Revision, "new name", 0)
	if err != nil || v.Version != 2 || !v.Current {
		t.Fatalf("commit: %+v, %v", v, err)
	}
	if len(e.Draft().Changes) != 0 {
		t.Error("the draft should have no changes after a commit")
	}
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); !errors.Is(err, ErrNoChanges) {
		t.Errorf("empty commit: %v", err)
	}
	if _, err := e.Load(1); err != nil {
		t.Fatal(err)
	}
	if got := e.Draft().Config.System.Hostname; got != "kvguard" {
		t.Errorf("loaded %q", got)
	}
	h, _ := e.History()
	if len(h) != 2 || h[0].Version != 2 {
		t.Errorf("history: %+v", h)
	}
}

func TestRestore(t *testing.T) {
	sys := &fakeSystem{}
	dir := t.TempDir()
	e := open(t, dir, sys)
	d := rename(t, e, "edge")
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); err != nil {
		t.Fatal(err)
	}
	if x, err := e.Version(2); err != nil || x.Restore != nil {
		t.Errorf("the running version: %+v, %v", x.Restore, err)
	}
	x, err := e.Version(1)
	if err != nil || x.Restore == nil || len(x.Restore.Changes) != 1 || *x.Restore.Changes[0].After != "kvguard" || len(x.Restore.Problems) != 0 {
		t.Fatalf("preview: %+v, %v", x.Restore, err)
	}
	seen := e.Draft().Revision
	d = rename(t, e, "unfinished")
	if _, err := e.Restore(t.Context(), "admin", 1, seen, "", 0); !errors.Is(err, ErrConflict) {
		t.Errorf("an edit nobody was warned about: %v", err)
	}
	if _, err := e.Restore(t.Context(), "admin", 9, d.Revision, "", 0); !errors.Is(err, ErrNoVersion) {
		t.Errorf("a version that does not exist: %v", err)
	}
	no := errors.New("no")
	if _, err := e.Restore(t.Context(), "admin", 1, d.Revision, "", 0, func(_, _ model.Config) error { return no }); !errors.Is(err, no) {
		t.Errorf("guard: %v", err)
	}
	if got := e.Draft().Config.System.Hostname; got != "unfinished" {
		t.Errorf("a refusal changed the draft to %q", got)
	}
	v, err := e.Restore(t.Context(), "admin", 1, d.Revision, "", time.Hour)
	if err != nil || v.Version != 3 || v.ConfirmBy == nil || *v.Comment != "Back to version 1" {
		t.Fatalf("restore: %+v, %v", v, err)
	}
	if c, _ := e.Running(); c.System.Hostname != "kvguard" || len(e.Draft().Changes) != 0 {
		t.Errorf("running %q, draft %+v", c.System.Hostname, e.Draft().Changes)
	}
	if _, err := e.Restore(t.Context(), "admin", 2, e.Draft().Revision, "", 0); !errors.Is(err, ErrPending) {
		t.Errorf("while a commit waits: %v", err)
	}
	if v, err := e.Cancel(t.Context()); err != nil || v.Version != 2 {
		t.Fatalf("cancel: %+v, %v", v, err)
	}
	if c, _ := e.Running(); c.System.Hostname != "edge" {
		t.Errorf("after cancel: %q", c.System.Hostname)
	}
	if v, err = e.Restore(t.Context(), "admin", 1, e.Draft().Revision, "mine", 0); err != nil || *v.Comment != "mine" {
		t.Fatalf("restore for good: %+v, %v", v, err)
	}
	if c, _ := open(t, dir, sys).Running(); c.System.Hostname != "kvguard" {
		t.Errorf("after a restart: %q", c.System.Hostname)
	}
}

func TestConflictingEditsAreRefused(t *testing.T) {
	e := open(t, t.TempDir(), &fakeSystem{})
	old := e.Draft()
	rename(t, e, "edge")
	if _, err := e.SetDraft(old.Revision, old.Config); !errors.Is(err, ErrConflict) {
		t.Errorf("got %v", err)
	}
	if _, err := e.Commit(t.Context(), "admin", old.Revision, "", 0); !errors.Is(err, ErrConflict) {
		t.Errorf("got %v", err)
	}
}

func TestInvalidOrRefusedDraftChangesNothing(t *testing.T) {
	sys := &fakeSystem{}
	e := open(t, t.TempDir(), sys)
	d := rename(t, e, "not a name")
	var p Problems
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); !errors.As(err, &p) {
		t.Errorf("got %v", err)
	}
	d = rename(t, e, "edge")
	sys.checkErr = errors.New("no")
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); err == nil {
		t.Error("the check result was ignored")
	}
	if len(sys.applied) != 0 {
		t.Errorf("applied %v", sys.applied)
	}
}

func TestFailedApplyReturns(t *testing.T) {
	sys := &fakeSystem{failApply: "edge"}
	e := open(t, t.TempDir(), sys)
	d := rename(t, e, "edge")
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); err == nil {
		t.Fatal("no error")
	}
	if c, v := e.Running(); c.System.Hostname != "kvguard" || v.Version != 1 || sys.last() != "kvguard" {
		t.Errorf("running %q version %d, applied %v", c.System.Hostname, v.Version, sys.applied)
	}
}

func TestTimedConfirm(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sys := &fakeSystem{}
		e := open(t, t.TempDir(), sys)
		d := rename(t, e, "edge")
		if _, err := e.Commit(t.Context(), "admin", d.Revision, "", time.Minute); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); !errors.Is(err, ErrPending) {
			t.Errorf("commit while waiting: %v", err)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if sys.last() != "kvguard" {
			t.Errorf("not undone: %v", sys.applied)
		}
		d = e.Draft()
		if d.Config.System.Hostname != "edge" {
			t.Error("the change should stay in the draft")
		}
		if _, err := e.Commit(t.Context(), "admin", d.Revision, "", time.Minute); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Confirm(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if sys.last() != "edge" {
			t.Errorf("undone although confirmed: %v", sys.applied)
		}
		// Version 2 was never confirmed, so 3 came after 1.
		l := e.Since(1)
		if len(l) != 2 || l[0].Info.Version != 2 || l[1].Info.Version != 3 || l[1].Base != 1 || len(l[1].Changes) == 0 || e.Since(3) != nil {
			t.Errorf("%+v", l)
		}
	})
}

func TestExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		sys := &fakeSystem{}
		e := open(t, t.TempDir(), sys)
		if _, err := e.Change(ctx, "admin", "", 0, func(c *model.Config) error {
			c.Users = append(c.Users, api.User{Name: "visitor", Expires: model.Ptr(time.Now().Add(time.Hour).Format(time.RFC3339))})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		e.Start(ctx)
		allowed := func() bool {
			c := e.View()
			return identity.Matches(c, []string{"visitor"}, "visitor", nil)
		}
		time.Sleep(59 * time.Minute)
		synctest.Wait()
		before := len(sys.applied)
		if !allowed() {
			t.Error("refused too early")
		}
		sys.failApply = "kvguard"
		time.Sleep(time.Minute + 2*expireEvery + time.Second)
		synctest.Wait()
		tries := len(sys.applied) - before
		if allowed() || tries < 2 || e.Fault() == "" {
			t.Errorf("allowed: %v, tried %d times, fault %q", allowed(), tries, e.Fault())
		}
		sys.failApply = ""
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(sys.applied) != before+tries+1 || e.Fault() != "" {
			t.Errorf("applied %d times after %d failures, fault %q", len(sys.applied)-before, tries, e.Fault())
		}
		stop()
		synctest.Wait()
	})
}

func TestRestartUndoesUnconfirmed(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	d := rename(t, e, "edge")
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", time.Hour); err != nil {
		t.Fatal(err)
	}
	e = open(t, dir, &fakeSystem{})
	if c, _ := e.Running(); c.System.Hostname != "kvguard" {
		t.Errorf("running %q", c.System.Hostname)
	}
}

func TestPasswordsStayHidden(t *testing.T) {
	e := open(t, t.TempDir(), &fakeSystem{})
	d := e.Draft()
	d.Config.Interfaces[0].Mode = api.InterfaceModeNone
	d.Config.Interfaces = append(d.Config.Interfaces, api.Interface{Name: "wan", Type: api.InterfaceTypePppoe, Mode: api.InterfaceModeNone,
		Parent: model.Ptr("eth0"), Username: model.Ptr("me"), Password: model.Ptr("secret")})
	d, err := e.SetDraft(d.Revision, d.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got := *d.Config.Interfaces[2].Password; got != model.SecretMask {
		t.Fatalf("password shown as %q", got)
	}
	for _, c := range d.Changes {
		if c.After != nil && *c.After == "secret" {
			t.Error("password shown in changes")
		}
	}
	if _, err := e.SetDraft(d.Revision, d.Config); err != nil {
		t.Fatal(err)
	}
	if got := *e.draft.Config.Interfaces[2].Password; got != "secret" {
		t.Errorf("password lost, now %q", got)
	}
}

type follower struct {
	prepared, running []string
	err               error
}

func (f *follower) Prepare(c model.Config) error {
	f.prepared = append(f.prepared, c.System.Hostname)
	return f.err
}
func (f *follower) Running(c model.Config) { f.running = append(f.running, c.System.Hostname) }

func TestFollowersSeeWhatIsInForce(t *testing.T) {
	sys, f := &fakeSystem{failApply: "broken"}, &follower{}
	e, err := Open(t.TempDir(), sys, first, f)
	if err != nil {
		t.Fatal(err)
	}
	e.Start(t.Context())
	d := rename(t, e, "broken")
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); err == nil {
		t.Fatal("the commit should have failed")
	}
	d = rename(t, e, "edge")
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Cancel(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"kvguard", "edge", "kvguard"}; !slices.Equal(f.running, want) {
		t.Errorf("running: %v, want %v", f.running, want)
	}
	if want := []string{"kvguard", "broken", "edge"}; !slices.Equal(f.prepared, want) {
		t.Errorf("prepared: %v, want %v", f.prepared, want)
	}
	f.err = errors.New("no")
	d = rename(t, e, "other")
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); !errors.Is(err, f.err) {
		t.Errorf("got %v", err)
	}
}

// A draft that misses a change would undo it with the next commit.
func TestDraftKeepsUpWithChangeAfterAStop(t *testing.T) {
	domain := func(c *model.Config) error { c.Dns.Domain = model.Ptr("new.example"); return nil }
	for _, confirm := range []time.Duration{0, time.Hour} {
		dir := t.TempDir()
		file := filepath.Join(dir, "draft.json")
		e := open(t, dir, &fakeSystem{})
		rename(t, e, "edge")
		before, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		v, err := e.Change(t.Context(), "server", "", confirm, domain)
		if err != nil {
			t.Fatal(err)
		}
		if confirm > 0 {
			if _, err := e.ConfirmVersion(v.Version); err != nil {
				t.Fatal(err)
			}
		}
		// The power went after the state was saved, but before the draft was.
		if err := os.WriteFile(file, before, 0o600); err != nil {
			t.Fatal(err)
		}
		for range 2 { // and once more, to see that it is not done twice
			e = open(t, dir, &fakeSystem{})
			d := e.Draft()
			if model.Str(d.Config.Dns.Domain) != "new.example" || d.Config.System.Hostname != "edge" {
				t.Errorf("confirm %v: the draft has domain %q, name %q", confirm, model.Str(d.Config.Dns.Domain), d.Config.System.Hostname)
			}
			d.Config.Dns.Domain = model.Ptr("later.example")
			if _, err := e.SetDraft(d.Revision, d.Config); err != nil {
				t.Fatal(err)
			}
			e = open(t, dir, &fakeSystem{})
			if got := model.Str(e.Draft().Config.Dns.Domain); got != "later.example" {
				t.Errorf("an old draft came back: %q", got)
			}
			d = e.Draft()
			d.Config.Dns.Domain = model.Ptr("new.example")
			if _, err := e.SetDraft(d.Revision, d.Config); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func commit(t *testing.T, e *Engine, confirm time.Duration, change func(c *model.Config)) api.Version {
	t.Helper()
	d := e.Draft()
	change(&d.Config)
	d, err := e.SetDraft(d.Revision, d.Config)
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.Commit(t.Context(), "admin", d.Revision, "", confirm)
	if err != nil {
		var p Problems
		errors.As(err, &p)
		t.Fatalf("%v: %+v", err, []api.Problem(p))
	}
	return v
}

func contents(e *Engine, name string) int { return len(e.Objects().Resolve(e.View())[name]) }

// A new name keeps what was learned about an entry, also when it is undone.
func TestNewNames(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	commit(t, e, 0, func(c *model.Config) {
		c.Addresses = append(c.Addresses, api.Address{Name: "seen", Type: api.AddressTypeDynamic})
		c.Users = append(c.Users, api.User{Name: "eye", Password: model.Ptr("a long password")})
	})
	if err := e.Objects().Update("seen", []string{"10.0.0.9"}, nil, 0); err != nil {
		t.Fatal(err)
	}
	var told []string
	e.OnRename(func(rs []model.Renamed) {
		for _, r := range rs {
			told = append(told, r.From+">"+r.To)
		}
	})
	rename := func(c *model.Config) {
		c.Addresses[0].Name = "known"
		c.Zones[1].Name = "lan"
		c.Users[1].Name = "ear"
	}
	commit(t, e, time.Hour, rename)
	if c := e.View(); contents(e, "known") != 1 || c.Policies[0].From != "lan" {
		t.Errorf("after it: %d addresses, policy from %s", contents(e, "known"), c.Policies[0].From)
	}
	if _, err := e.Cancel(t.Context()); err != nil {
		t.Fatal(err)
	}
	if contents(e, "seen") != 1 {
		t.Error("going back lost the addresses")
	}
	if len(told) != 6 {
		t.Error(told)
	}
	// The draft still has the new names. A change of the running configuration, by the
	// names there, finds the same entries in it.
	if err := e.EditUser("eye", func(u *api.User) error {
		u.Tokens = &[]api.Token{{Name: "x", Hash: model.Ptr(strings.Repeat("ab", 32))}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Change(t.Context(), "admin", "", 0, func(c *model.Config) error {
		for i := range c.Zones {
			if c.Zones[i].Name == "inside" {
				c.Zones[i].Description = model.Ptr("home")
				c.Policies = append(c.Policies, api.Policy{Name: "more", From: "inside", To: "outside", Action: api.PolicyActionDeny})
				return nil
			}
		}
		return errors.New("there is no zone inside")
	}); err != nil {
		t.Fatal(err)
	}
	d := e.Draft()
	if len(d.Problems) > 0 || len(d.Changes) != 3 || len(model.List(d.Config.Users[1].Tokens)) != 1 || d.Config.Policies[1].From != "lan" {
		t.Errorf("the draft: %+v %+v", d.Problems, d.Changes)
	}
	// An earlier version gets the password that the user has now, whatever the name.
	commit(t, e, 0, func(*model.Config) {})
	if x := must(e.Version(2)); x.Restore == nil {
		t.Error("cannot go back")
	}
	if _, err := e.Load(2); err != nil {
		t.Fatal(err)
	}
	if u, _ := model.User(e.RawDraft(), "eye"); len(model.List(u.Tokens)) != 1 {
		t.Error("the token is gone")
	}
}

// A restart undoes what nobody confirmed, and the names with it.
func TestRestartUndoesNewNames(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	commit(t, e, 0, func(c *model.Config) {
		c.Addresses = append(c.Addresses, api.Address{Name: "seen", Type: api.AddressTypeDynamic})
	})
	if err := e.Objects().Update("seen", []string{"10.0.0.9"}, nil, 0); err != nil {
		t.Fatal(err)
	}
	commit(t, e, time.Hour, func(c *model.Config) { c.Addresses[0].Name = "known" })
	e = open(t, dir, &fakeSystem{})
	if contents(e, "seen") != 1 || len(e.undone) != 1 || e.undone[0].To != "seen" {
		t.Errorf("%d addresses, undone %+v", contents(e, "seen"), e.undone)
	}
}

// What does not move to its new name refuses the commit, and nothing is lost, also not
// of an object that was deleted and whose name another one took.
func TestRefusedNewNameLosesNothing(t *testing.T) {
	e := open(t, t.TempDir(), &fakeSystem{})
	commit(t, e, 0, func(c *model.Config) {
		c.Addresses = append(c.Addresses, api.Address{Name: "a", Type: api.AddressTypeDynamic}, api.Address{Name: "b", Type: api.AddressTypeDynamic})
	})
	if err := errors.Join(e.Objects().Update("a", []string{"10.0.0.9"}, nil, 0), e.Objects().Update("b", []string{"10.0.0.1", "10.0.0.5"}, nil, 0)); err != nil {
		t.Fatal(err)
	}
	full := errors.New("the disk is full")
	moves := 0
	e.OnMove(func([]model.Renamed) error {
		if moves++; moves == 1 {
			return full
		}
		return nil
	})
	d := e.Draft()
	d.Config.Addresses = d.Config.Addresses[:1]
	d.Config.Addresses[0].Name = "b"
	d = must(e.SetDraft(d.Revision, d.Config))
	if _, err := e.Commit(t.Context(), "admin", d.Revision, "", 0); !errors.Is(err, full) {
		t.Fatal(err)
	}
	if moves != 2 || contents(e, "a") != 1 || contents(e, "b") != 2 || len(e.View().Addresses) != 2 {
		t.Errorf("%d moves, %d and %d addresses", moves, contents(e, "a"), contents(e, "b"))
	}
}

// Somebody else in the draft can have the name of a user who is running.
func TestCredentialsOfTheRightUser(t *testing.T) {
	e := open(t, t.TempDir(), &fakeSystem{})
	commit(t, e, 0, func(c *model.Config) {
		c.Users = append(c.Users, api.User{Name: "bob", Password: model.Ptr("a long password")}, api.User{Name: "eve", Password: model.Ptr("a long password")})
	})
	d := e.Draft()
	n := len(d.Config.Users)
	d.Config.Users[n-2].Name = "rob"
	d.Config.Users = append(d.Config.Users[:n-1], api.User{Name: "bob", Password: model.Ptr("another long one")}, api.User{Name: "eve", Password: model.Ptr("another long one"), Uuid: model.Ptr("11111111-1111-4111-8111-111111111111")})
	must(e.SetDraft(d.Revision, d.Config))
	for _, name := range []string{"bob", "eve"} {
		if err := e.EditUser(name, func(u *api.User) error {
			u.Tokens = &[]api.Token{{Name: "x", Hash: model.Ptr(strings.Repeat("ab", 32))}}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]int{"rob": 1, "bob": 0, "eve": 0} {
		if u, ok := model.User(e.RawDraft(), name); !ok || len(model.List(u.Tokens)) != want {
			t.Errorf("%s: %v, %d tokens", name, ok, len(model.List(u.Tokens)))
		}
	}
}
