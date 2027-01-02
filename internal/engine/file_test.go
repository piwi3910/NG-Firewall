package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func change(t *testing.T, dir, old, new string) {
	t.Helper()
	p := filepath.Join(dir, ConfigFile)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), old) {
		t.Fatalf("%q is not in\n%s", old, b)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), old, new, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func host(e *Engine) string { c, _ := e.Running(); return c.System.Hostname }

func TestEditedFileIsLoaded(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	d := rename(t, e, "one")
	if _, err := e.Commit(context.Background(), "u", d.Revision, "", 0); err != nil {
		t.Fatal(err)
	}
	change(t, dir, "hostname one;", "hostname two;")
	e = open(t, dir, &fakeSystem{})
	if host(e) != "two" || e.Draft().Config.System.Hostname != "two" || len(e.Draft().Changes) != 0 {
		t.Errorf("running %s, draft %+v", host(e), e.Draft().Changes)
	}
	if h, _ := e.History(); len(h) != 3 || h[0].User != "file" {
		t.Errorf("history %+v", h)
	}
	// Nothing changed, so nothing is loaded again.
	if e = open(t, dir, &fakeSystem{}); len(must(e.History())) != 3 {
		t.Error("an unchanged file made a version")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestBrokenFileIsSetAside(t *testing.T) {
	for name, c := range map[string]struct {
		new string
		sys fakeSystem
	}{
		"typing mistake": {new: "hostname two"},
		"invalid value":  {new: `hostname "a b";`},
		"refused":        {new: "hostname two;", sys: fakeSystem{checkErr: errors.New("no")}},
	} {
		dir := t.TempDir()
		open(t, dir, &fakeSystem{})
		change(t, dir, "hostname kvguard;", c.new)
		e := open(t, dir, &c.sys)
		if host(e) != "kvguard" || e.Notice() == "" {
			t.Errorf("%s: running %s, notice %q", name, host(e), e.Notice())
		}
		b, err := os.ReadFile(filepath.Join(dir, ConfigFile+".rejected"))
		if err != nil || !strings.Contains(string(b), c.new) {
			t.Errorf("%s: the refused file is lost: %v", name, err)
		}
		if e = open(t, dir, &fakeSystem{}); host(e) != "kvguard" {
			t.Errorf("%s: the good file did not come back", name)
		}
	}
}

func TestFileHasOnlyConfirmedChanges(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	d := rename(t, e, "one")
	if _, err := e.Commit(context.Background(), "u", d.Revision, "", 1e12); err != nil {
		t.Fatal(err)
	}
	if e2 := open(t, dir, &fakeSystem{}); host(e2) != "kvguard" {
		t.Errorf("an unconfirmed change survived: %s", host(e2))
	}
	e = open(t, dir, &fakeSystem{})
	d = rename(t, e, "two")
	if _, err := e.Commit(context.Background(), "u", d.Revision, "", 1e12); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Confirm(); err != nil {
		t.Fatal(err)
	}
	if e = open(t, dir, &fakeSystem{}); host(e) != "two" {
		t.Errorf("a confirmed change is lost: %s", host(e))
	}
}

func TestFileOnAnotherFirewall(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	d := e.Draft()
	d.Config.Interfaces = append(d.Config.Interfaces, api.Interface{Name: "dsl", Type: api.InterfaceTypePppoe, Mode: api.InterfaceModeNone, Parent: model.Ptr("eth0"), Username: model.Ptr("u"), Password: model.Ptr("secret-word")})
	d.Config.Interfaces[0].Mode = api.InterfaceModeNone
	d.Config.Interfaces[0].RequestPrefix, d.Config.Interfaces[1].PrefixFrom = nil, nil
	d, err := e.SetDraft(d.Revision, d.Config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(context.Background(), "u", d.Revision, "", 0); err != nil {
		t.Fatal(err)
	}
	b := must(os.ReadFile(filepath.Join(dir, ConfigFile)))
	if strings.Contains(string(b), "secret-word") {
		t.Error("the password is readable in the file")
	}
	// The same firewall, with nothing left but the file and the key.
	same := t.TempDir()
	for _, f := range []string{ConfigFile, "secret.key"} {
		if err := os.WriteFile(filepath.Join(same, f), must(os.ReadFile(filepath.Join(dir, f))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := open(t, same, &fakeSystem{}).Running()
	if got := model.Str(c.Interfaces[len(c.Interfaces)-1].Password); got != "secret-word" {
		t.Errorf("password after moving with the key: %q", got)
	}
	// Another firewall refuses the sealed password and says why.
	other := t.TempDir()
	open(t, other, &fakeSystem{})
	if err := os.WriteFile(filepath.Join(other, ConfigFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if e := open(t, other, &fakeSystem{}); !strings.Contains(e.Notice(), "another firewall") {
		t.Errorf("notice %q", e.Notice())
	}
}

// In the worst case somebody edits the file, and a new name has to be typed once.
func TestNewNameInTheFile(t *testing.T) {
	dir := t.TempDir()
	open(t, dir, &fakeSystem{})
	change(t, dir, "zone inside {", "zone lan {")
	e := open(t, dir, &fakeSystem{})
	c := e.View()
	if n := e.Notice(); n != "" || c.Zones[1].Name != "lan" || c.Policies[0].From != "lan" {
		t.Errorf("zone %s, policy from %s. %s", c.Zones[1].Name, c.Policies[0].From, n)
	}
}

// Files and versions from before entries had a uuid count as the same.
func TestFromBeforeEntriesHadAUuid(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	rename(t, e, "edge")
	strip := regexp.MustCompile(`(?m)^ *uuid .*\n|"uuid": *"[^"]*",|,\s*"uuid": *"[^"]*"`)
	for _, f := range []string{ConfigFile, "draft.json", "versions/000001.json"} {
		p := filepath.Join(dir, f)
		b := must(os.ReadFile(p))
		if !strings.Contains(string(b), "uuid") {
			t.Fatalf("%s has no uuid", f)
		}
		if err := os.WriteFile(p, strip.ReplaceAll(b, nil), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e = open(t, dir, &fakeSystem{})
	// Whoever edits the file next finds them there, and it is not written again without a reason.
	p := filepath.Join(dir, ConfigFile)
	b := must(os.ReadFile(p))
	if !strings.Contains(string(b), "uuid "+*e.View().Zones[0].Uuid) {
		t.Error("the file got no uuids")
	}
	b = append([]byte("# mine\n"), b...)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	e = open(t, dir, &fakeSystem{})
	if got := must(os.ReadFile(p)); string(got) != string(b) {
		t.Error("the file was written again")
	}
	d := e.Draft()
	if h := must(e.History()); len(h) != 1 || len(d.Changes) != 1 || *d.Config.Zones[0].Uuid != *e.View().Zones[0].Uuid {
		t.Errorf("%d versions, changes %+v", len(h), d.Changes)
	}
}

// An update must not lock anyone out whose firewall uses the new port of the web
// interface for something else.
func TestOldConfigurationKeepsPort443(t *testing.T) {
	dir := t.TempDir()
	e := open(t, dir, &fakeSystem{})
	c, v := e.Running()
	if model.WebPort(c) != 4443 {
		t.Fatalf("a new firewall has port %d", model.WebPort(c))
	}
	// As the earlier software left it: something on 4443, and no word about a port.
	c.DestinationNat = append(c.DestinationNat, api.DestinationNat{Name: "nas", From: "inside", Protocol: "tcp", Port: "4443", Target: "192.168.1.9"})
	model.Modernize(&c)
	if err := errors.Join(e.writeVersion(version{Version: v.Version, Config: c}), e.writeFile(c), e.saveDraft(c)); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(dir); err != nil {
		t.Errorf("the update would be refused: %v", err)
	}
	e = open(t, dir, &fakeSystem{})
	c, _ = e.Running()
	if model.WebPort(c) != 443 || len(c.Policies) != 2 {
		t.Errorf("port %d, %+v", model.WebPort(c), c.Policies)
	}
	if d := e.Draft(); len(d.Changes)+len(d.Problems) != 0 {
		t.Errorf("draft %+v %+v", d.Changes, d.Problems)
	}
	if h := must(e.History()); len(h) != 1 {
		t.Errorf("the file made a version: %+v", h)
	}
}
