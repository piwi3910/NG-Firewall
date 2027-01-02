package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestOldBackupsGo(t *testing.T) {
	const done, part, bad, now = api.StoredWorkloadBackupStateComplete, api.StoredWorkloadBackupStatePartial, api.StoredWorkloadBackupStateFailed, api.StoredWorkloadBackupStateRunning
	for _, x := range []struct {
		states []api.StoredWorkloadBackupState // the newest first
		keep   int
		want   string
	}{
		{[]api.StoredWorkloadBackupState{done, done, done}, 2, "c"},
		{[]api.StoredWorkloadBackupState{now, done, done, done}, 2, "d"},
		{[]api.StoredWorkloadBackupState{done, bad, done}, 2, "b"},
		// The last one that has everything is worth more than newer ones that do not.
		{[]api.StoredWorkloadBackupState{part, part, done, done}, 2, "d"},
		{[]api.StoredWorkloadBackupState{bad, bad, done}, 1, "a b"},
	} {
		var all []storedBackup
		for i, s := range x.states {
			all = append(all, storedBackup{StoredWorkloadBackup: api.StoredWorkloadBackup{Id: string(rune('a' + i)), State: s}, schedule: "s"},
				storedBackup{StoredWorkloadBackup: api.StoredWorkloadBackup{Id: "other", State: bad}, schedule: "another"})
		}
		if got := strings.Join(surplus(all, "s", x.keep), " "); got != x.want {
			t.Errorf("%v, keep %d: %s goes, not %s", x.states, x.keep, got, x.want)
		}
	}
}

func TestWhatABackupHolds(t *testing.T) {
	var x veleroBackup
	var volumes []veleroVolume
	note, _ := json.Marshal(contents{Schedule: "nightly", Firewall: "fw", Parts: []inside{{Name: "wiki"}, {Name: "vm", Machine: true}, {Name: "lost", Missing: "It has no disks yet"}}})
	x.Metadata.Name, x.Metadata.Notes = "b-1", map[string]string{contentsNote: string(note)}
	x.Status.Phase = "Completed"
	for _, n := range []string{"wiki", "vm"} {
		var v veleroVolume
		v.Metadata.Labels = map[string]string{"velero.io/backup-name": "b-1"}
		v.Spec.Pod.Name, v.Status.Phase, v.Status.Progress.Total = n, "Completed", 5
		volumes = append(volumes, v)
	}
	s := describe(x, volumes)
	if s.State != api.StoredWorkloadBackupStatePartial || !s.Workloads[1].Stored || s.Workloads[2].Stored || *s.Workloads[2].Message != "It has no disks yet" {
		t.Errorf("%+v", s)
	}
	// Velero can call a backup complete that has nothing in it.
	if s := describe(x, nil); s.State != api.StoredWorkloadBackupStateFailed {
		t.Errorf("an empty one is %s", s.State)
	}
}

func TestExchange(t *testing.T) {
	root := t.TempDir()
	write := func(name, text string) {
		f := filepath.Join(root, name, "f")
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(f, []byte(text), 0o600)
	}
	read := func(name string) string { b, _ := os.ReadFile(filepath.Join(root, name, "f")); return string(b) }
	write("wiki", "old")
	if exchange(root, "wiki") == nil || read("wiki") != "old" {
		t.Error("the data is gone although nothing was restored")
	}
	write(restoredDir+"/wiki", "new")
	if err := exchange(root, "wiki"); err != nil || read("wiki") != "new" || read(replaced+"wiki") != "old" {
		t.Errorf("%v: %s", err, read("wiki"))
	}
	if err := tidy(root); err != nil || read("wiki") != "new" || read(replaced+"wiki") != "" {
		t.Errorf("%v: %s", err, read("wiki"))
	}
	// Interrupted between the two steps.
	if err := os.Rename(filepath.Join(root, "wiki"), filepath.Join(root, replaced+"wiki")); err != nil {
		t.Fatal(err)
	}
	if err := tidy(root); err != nil || read("wiki") != "new" {
		t.Errorf("%v: the data did not come back", err)
	}
}

func TestSnapshotWithoutBtrfs(t *testing.T) {
	root := t.TempDir()
	if isSubvolume(root) {
		t.Skip("this is Btrfs")
	}
	_ = os.MkdirAll(filepath.Join(root, "wiki/data"), 0o700)
	_ = os.WriteFile(filepath.Join(root, "wiki/data/f"), []byte("x"), 0o600)
	l := []saved{{Container: &api.Container{Name: "wiki"}}, {Container: &api.Container{Name: "plain"}}, {Machine: &api.VirtualMachine{Name: "vm"}}}
	for range 2 { // the second takes the place of the first
		missing, err := snapshot(t.Context(), root, l)
		if err != nil || len(missing) != 1 || missing["vm"] == "" {
			t.Fatalf("%v %v", missing, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(snapshotDir(root), "wiki/data/f")); string(b) != "x" {
		t.Error("the file is not in it")
	}
	if err := dropSnapshot(t.Context(), root); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(snapshotDir(root)); err == nil {
		t.Error("the snapshot stays")
	}
}

func TestACopyIsNotTheOriginal(t *testing.T) {
	id := api.Uuid("6c6f3c52-4c8f-4a51-9a63-6b6c2c0a7d11")
	x := api.Container{Name: "wiki", Uuid: &id, Image: "x", Companions: &[]api.ContainerCompanion{{Name: "db", Uuid: &id, Image: "y"}}}
	y, err := Anew(x)
	if err != nil || y.Uuid != nil || (*y.Companions)[0].Uuid != nil || (*y.Companions)[0].Image != "y" || x.Uuid == nil {
		t.Errorf("%+v %v", y, err)
	}
}

func TestVeleroListensOnlyHere(t *testing.T) {
	c := model.Config{WorkloadBackup: &api.WorkloadBackup{Password: model.Ptr("the password of the backups")}}
	l := velero(c, "image", "the key")
	all, _ := json.Marshal(l)
	for _, o := range l {
		b, _ := json.Marshal(o)
		if k := o["kind"]; k != "Secret" && (strings.Contains(string(b), "the key") || strings.Contains(string(b), "the password")) {
			t.Errorf("a secret stands in the %v", k)
		}
		if o["kind"] != "Deployment" && o["kind"] != "DaemonSet" {
			continue
		}
		args := o["spec"].(object)["template"].(object)["spec"].(object)["containers"].([]object)[0]["args"].([]string)
		if !slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--metrics-address=198.18.0.1:") }) {
			t.Errorf("%v listens at %v", o["kind"], args)
		}
	}
	if !strings.Contains(string(all), `"--profiler-address="`) {
		t.Error("the profiler of Velero has an address")
	}
}
