package update

import (
	"slices"
	"testing"
	"time"
)

func TestReadPlan(t *testing.T) {
	p := readPlan(`NOTE: This is only a simulation!
Inst ngfw [2.1.0] (2.1.1 localhost [amd64]) []
Inst libnew (1.0-1 localhost [amd64])
Inst frr [10.3-1] (10.3-2 localhost [amd64])
Remv old [1.0]
Conf ngfw (2.1.1 localhost [amd64])
`)
	if !slices.Equal(p.upgraded, []string{"ngfw", "frr"}) || !slices.Equal(p.added, []string{"libnew"}) || !slices.Equal(p.removed, []string{"old"}) {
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
ExecStart={ path=/usr/sbin/ngfwd ; argv[]=/usr/sbin/ngfwd -cluster ; ignore_errors=no ; start_time=[n/a] ; pid=0 }
ExecMainStartTimestampMonotonic=1000000
Id=ngfw-cluster.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/ngfw-cluster.service
DropInPaths=

Type=notify
ExecStart={ path=/usr/sbin/ngfwd ; argv[]=/usr/sbin/ngfwd ; pid=2 }
ExecMainStartTimestampMonotonic=1000000
Id=ngfwd.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/ngfwd.service

Type=notify
ExecStart={ path=/usr/lib/ngfw/ngfw-apps ; argv[]=/usr/lib/ngfw/ngfw-apps ; pid=3 }
ExecMainStartTimestampMonotonic=1000000
Id=ngfw-apps.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/ngfw-apps.service

Type=notify
ExecStart={ path=/usr/lib/ngfw/ngfw-decrypt ; argv[]=/usr/lib/ngfw/ngfw-decrypt ; pid=3 }
ExecMainStartTimestampMonotonic=9000000
Id=ngfw-decrypt.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/ngfw-decrypt.service

Type=notify
ExecStart={ path=/usr/lib/ngfw/ngfw-webfirewall ; argv[]=/usr/lib/ngfw/ngfw-webfirewall ; pid=0 }
Id=ngfw-webfirewall.service
ActiveState=inactive
FragmentPath=/usr/lib/systemd/system/ngfw-webfirewall.service

Type=notify
ExecStart={ path=/usr/sbin/unbound ; argv[]=/usr/sbin/unbound ; pid=9 }
ExecMainStartTimestampMonotonic=1000000
Id=ngfw-unbound.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/ngfw-unbound.service

Type=simple
ExecStart={ path=/usr/sbin/pppd ; argv[]=/usr/sbin/pppd call ngfw-wan nodetach ; pid=9 }
ExecMainStartTimestampMonotonic=1000000
Id=ngfw-pppoe@wan.service
ActiveState=active
FragmentPath=/usr/lib/systemd/system/ngfw-pppoe@.service
`)
	changed := []string{"/usr/sbin/ngfwd", "/usr/lib/ngfw/ngfw-apps", "/usr/lib/ngfw/ngfw-decrypt", "/usr/lib/ngfw/ngfw-webfirewall", "/usr/lib/systemd/system/ngfw-pppoe@.service"}
	// The control service is separate, one started again already, one does not
	// run, one did not change, and the line of the provider stays up.
	if got := needsRestart(all, changed, 5*time.Second); !slices.Equal(got, []string{"ngfw-apps.service", "ngfw-cluster.service"}) {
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
