package update

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReadPlan(t *testing.T) {
	p := readPlan(`NOTE: This is only a simulation!
Inst kvguard [2.1.0] (2.1.1 localhost [amd64]) []
Inst libnew (1.0-1 localhost [amd64])
Inst frr [10.3-1] (10.3-2 localhost [amd64])
Remv old [1.0]
Conf kvguard (2.1.1 localhost [amd64])
`)
	if !slices.Equal(p.upgraded, []string{"kvguard", "frr"}) || !slices.Equal(p.added, []string{"libnew"}) || !slices.Equal(p.removed, []string{"old"}) {
		t.Errorf("%+v", p)
	}
}

func TestDifferences(t *testing.T) {
	got := differences(map[string]string{"/same": "1", "/changed": "1", "/gone": "1"}, map[string]string{"/same": "1", "/changed": "2", "/new": "1"})
	if !slices.Equal(got, []string{"/changed", "/gone", "/new"}) {
		t.Error(got)
	}
}

func TestNeedsRestart(t *testing.T) {
	all := readServices(`Type=exec
ExecStart={ path=/usr/sbin/kvguardd ; argv[]=/usr/sbin/kvguardd -cluster ; ignore_errors=no ; start_time=[n/a] ; pid=0 }
ExecMainStartTimestampMonotonic=1000000
Id=kvguard-cluster.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/kvguard-cluster.service
DropInPaths=

Type=notify
ExecStart={ path=/usr/sbin/kvguardd ; argv[]=/usr/sbin/kvguardd ; pid=2 }
ExecMainStartTimestampMonotonic=1000000
Id=kvguardd.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/kvguardd.service

Type=notify
ExecStart={ path=/usr/lib/kvguard/kvguard-apps ; argv[]=/usr/lib/kvguard/kvguard-apps ; pid=3 }
ExecMainStartTimestampMonotonic=1000000
Id=kvguard-apps.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/kvguard-apps.service

Type=notify
ExecStart={ path=/usr/lib/kvguard/kvguard-decrypt ; argv[]=/usr/lib/kvguard/kvguard-decrypt ; pid=3 }
ExecMainStartTimestampMonotonic=9000000
Id=kvguard-decrypt.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/kvguard-decrypt.service

Type=notify
ExecStart={ path=/usr/lib/kvguard/kvguard-webfirewall ; argv[]=/usr/lib/kvguard/kvguard-webfirewall ; pid=0 }
Id=kvguard-webfirewall.service
ActiveState=inactive
FragmentPath=/usr/lib/systemd/system/kvguard-webfirewall.service

Type=notify
ExecStart={ path=/usr/sbin/unbound ; argv[]=/usr/sbin/unbound ; pid=9 }
ExecMainStartTimestampMonotonic=1000000
Id=kvguard-unbound.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/kvguard-unbound.service

Type=simple
ExecStart={ path=/usr/sbin/pppd ; argv[]=/usr/sbin/pppd call kvguard-wan nodetach ; pid=9 }
ExecMainStartTimestampMonotonic=1000000
Id=kvguard-pppoe@wan.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/kvguard-pppoe@.service
`)
	changed := []string{"/usr/sbin/kvguardd", "/usr/lib/kvguard/kvguard-apps", "/usr/lib/kvguard/kvguard-decrypt", "/usr/lib/kvguard/kvguard-webfirewall", "/usr/lib/systemd/system/kvguard-pppoe@.service"}
	// The control service is separate, one started again already, one does not
	// run, one did not change, and the line of the provider stays up.
	if got := needsRestart(all, changed, 5*time.Second); !slices.Equal(got, []string{"kvguard-apps.service", "kvguard-cluster.service"}) {
		t.Error(got)
	}
}

func TestBackupDue(t *testing.T) {
	now := time.Now()
	s := State{Systems: []System{{Name: "a", Started: true}, {Name: "b", Started: true, Installed: now.Add(-time.Hour)}}, Patches: 4}
	if s.backupDue("b", now) {
		t.Error("a recent backup is replaced")
	}
	s.Patches = 5
	if !s.backupDue("b", now) {
		t.Error("the backup falls behind")
	}
	s.Patches = 0
	if !s.backupDue("b", now.Add(8*24*time.Hour)) {
		t.Error("an old backup stays")
	}
	s.Systems[1].Failed = true
	if !s.backupDue("b", now) || !(&State{}).backupDue("b", now) {
		t.Error("there is no working backup")
	}
}

func TestRestart(t *testing.T) {
	for notes, want := range map[string]string{
		"More colours": "", "Fixes\n\nRestart: a hole in the kernel is closed\nMore": "a hole in the kernel is closed", "restart:": "its makers ask for it",
	} {
		if got := (Manifest{Notes: notes}).Restart(); got != want {
			t.Errorf("%q: %q", notes, got)
		}
	}
}

func TestMaySynchronize(t *testing.T) {
	a := System{Name: "a", Version: "3", Started: true}
	for name, x := range map[string]struct {
		s  State
		ok bool
	}{
		"older":    {State{Systems: []System{a, {Name: "b", Version: "2", Started: true}}}, true},
		"failed":   {State{Systems: []System{a, {Name: "b", Version: "4", Failed: true}}}, true},
		"empty":    {State{Systems: []System{a}}, true},
		"waiting":  {State{Systems: []System{a, {Name: "b", Version: "4"}}}, false},
		"on trial": {State{Systems: []System{a}, Trial: &Trial{System: "a"}}, false},
		"live":     {State{Systems: []System{a}, Live: &Live{System: "a"}}, false},
	} {
		if err := x.s.maySynchronize("a"); (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUnlike(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	for _, d := range []string{from, to} {
		if err := errors.Join(os.Mkdir(filepath.Join(d, "usr"), 0o755), os.WriteFile(filepath.Join(d, "usr/program"), []byte("one"), 0o755), os.Symlink("/nowhere", filepath.Join(d, "usr/link"))); err != nil {
			t.Fatal(err)
		}
	}
	if err := unlike(from, to, "usr"); err != nil {
		t.Error(err)
	}
	if err := os.WriteFile(filepath.Join(to, "usr/program"), []byte("two"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unlike(from, to, "usr"); err == nil || !strings.Contains(err.Error(), "program") {
		t.Errorf("a damaged copy is not noticed: %v", err)
	}
}
