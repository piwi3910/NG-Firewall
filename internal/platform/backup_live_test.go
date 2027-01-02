package platform

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/offsite"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

type noEngine struct{ offsite.Engine }

// TestBackupLive backs up and restores with a real Velero, but without our own parts of
// Kubernetes, so any K3s with the address 198.18.0.1 will do. KVGUARD_KUBECONFIG is its file,
// KVGUARD_BACKUP_IMAGE the image of the module there, and KVGUARD_PLACE the destination. It uses
// /var/lib/kvguard-volumes. TestRealBackup does the same with everything, and a machine.
func TestBackupLive(t *testing.T) {
	file, image := os.Getenv("KVGUARD_KUBECONFIG"), os.Getenv("KVGUARD_BACKUP_IMAGE")
	if file == "" || image == "" {
		t.Skip("needs Kubernetes and the image of the module")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	k, err := newClient(file)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var place api.BackupPlace
	must(json.Unmarshal([]byte(os.Getenv("KVGUARD_PLACE")), &place))
	schedule := api.WorkloadBackupSchedule{Name: "Nightly", Uuid: model.Ptr("5b0f5c3e-0000-4000-8000-000000000001"), Destination: place.Name, Time: model.Ptr("02:00"), Keep: model.Ptr(2)}
	c := model.Config{
		WorkloadBackup:  &api.WorkloadBackup{Password: model.Ptr("a long password"), Destinations: &[]api.BackupPlace{place}, Schedules: &[]api.WorkloadBackupSchedule{schedule}},
		Containers:      &[]api.Container{{Name: "wiki", Image: "wiki", Interface: "lan"}, {Name: "empty", Image: "none", Interface: "lan", Disabled: model.Ptr(true)}},
		VirtualMachines: &[]api.VirtualMachine{{Name: "ubuntu", Disabled: model.Ptr(true), Password: model.Ptr("secret")}},
	}
	c.System.Hostname = "fw"

	m := New(false)
	var said []string
	m.publish = func(kind, subject, text string) { said = append(said, kind+" "+subject); t.Log(kind, text) }
	b := m.UseBackups(filepath.Join(t.TempDir(), "backups.json"), offsite.New(filepath.Join(t.TempDir(), "offsite.json"), noEngine{}))
	m.Running(c)
	m.Entered(c)
	m.reach = k
	m.modules[backupModule] = api.ModuleStatus{State: api.ModuleStateRunning}

	base := append(base(), must2(veleroBase())...)
	for _, o := range append(base, velero(c, image, b.state.Key)...) {
		must(until(ctx, 20*time.Second, "definitions are not there", func() (bool, error) {
			err := k.apply(ctx, o)
			return err == nil, func() error {
				if errors.Is(err, errNotThere) {
					return nil
				}
				return err
			}()
		}))
	}
	// Something that has the files open, as the container would.
	user := object{"apiVersion": "v1", "kind": "Pod", "metadata": meta("wiki", UserNamespace), "spec": object{
		"hostNetwork": true, "automountServiceAccountToken": false, "terminationGracePeriodSeconds": 1, "tolerations": always,
		"containers": []object{{"name": "wiki", "image": render.PauseImage, "imagePullPolicy": "Never", "volumeMounts": []object{{"name": "data", "mountPath": "/data"}}}},
		"volumes":    []object{{"name": "data", "hostPath": object{"path": filepath.Join(b.root, "wiki"), "type": "DirectoryOrCreate"}}},
	}}
	go func() {
		for ctx.Err() == nil {
			m.mu.Lock()
			held := m.held["wiki"]
			m.mu.Unlock()
			if held {
				_ = k.remove(ctx, "Pod", UserNamespace, "wiki")
			} else {
				_ = k.apply(ctx, user)
			}
			m.mu.Lock()
			m.steps++
			m.mu.Unlock()
			time.Sleep(time.Second)
		}
	}()

	page, disk := filepath.Join(b.root, "wiki/data/page"), filepath.Join(b.root, "ubuntu/disk/disk.img")
	for _, d := range []string{"wiki", "empty", "ubuntu", "copy"} {
		must(os.RemoveAll(filepath.Join(b.root, d)))
	}
	must(os.MkdirAll(filepath.Dir(page), 0o755))
	must(os.MkdirAll(filepath.Dir(disk), 0o755))
	must(os.MkdirAll(filepath.Join(b.root, "ubuntu/disk:installer-1"), 0o755))
	must(os.WriteFile(page, []byte("first"), 0o640))
	must(os.Chown(page, 1000, 1001))
	f, err := os.Create(disk)
	must(err)
	must(f.Truncate(2 << 30))
	_, err = f.WriteAt([]byte("boot"), 1<<30)
	must(errors.Join(err, f.Close()))

	run := func() api.WorkloadBackupStatus {
		t.Helper()
		for {
			if err := b.look(ctx, c); err == nil {
				break
			} else if !errors.Is(err, errStarting) {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
		}
		b.work(ctx)
		s := b.Status(time.Now(), func(api.BackupPlace) string { return "" })
		v, _ := json.Marshal(s)
		t.Logf("%s", v)
		return s
	}
	must(b.Start("Nightly"))
	s := run()
	if len(s.Backups) != 1 || s.Backups[0].State != api.StoredWorkloadBackupStateComplete || len(s.Backups[0].Workloads) != 3 {
		t.Fatal("no complete backup")
	}
	first := s.Backups[0].Id
	must(os.WriteFile(page, []byte("second"), 0o640))
	must(b.Start("Nightly"))
	if s = run(); len(s.Backups) != 2 {
		t.Fatal("no second backup")
	}

	must(b.Restore(first, "wiki", "wiki"))
	must(b.Restore(first, "ubuntu", "copy"))
	run()
	if v, err := os.ReadFile(page); string(v) != "first" {
		t.Errorf("the page is %q, %v", v, err)
	}
	if i, err := os.Stat(page); err != nil || i.Mode().Perm() != 0o640 {
		t.Error("the page has other rights", err)
	}
	v := make([]byte, 4)
	g, err := os.Open(filepath.Join(b.root, "copy/disk/disk.img"))
	must(err)
	_, _ = g.ReadAt(v, 1<<30)
	i, _ := g.Stat()
	if string(v) != "boot" || i.Size() != 2<<30 {
		t.Errorf("the disk has %q and %d bytes", v, i.Size())
	}
	_, x, err := b.Settings(ctx, first, "ubuntu")
	if err != nil || model.Str(x.Password) != "secret" {
		t.Error("no settings", err)
	}
	if l, _ := filepath.Glob(filepath.Join(b.root, ".*/*")); len(l) > 0 {
		t.Error("something stays:", l)
	}

	// The third takes the place of the first.
	must(b.Start("Nightly"))
	run()
	must(until(ctx, 30*time.Second, "the first backup stays", func() (bool, error) {
		err := b.read(ctx, k)
		x, _ := b.find(first)
		return x.Id == "", err
	}))
	// Cleaning up needs a pod of its own, which has to reach our storage.
	started := time.Now().Truncate(time.Second)
	repositories, err := list[veleroRepository](ctx, k, "BackupRepository", SystemNamespace)
	must(err)
	r := repositories[0]
	must(k.apply(ctx, object{"apiVersion": "velero.io/v1", "kind": "BackupRepository", "metadata": object{"name": r.Metadata.Name, "namespace": SystemNamespace}, "spec": object{"maintenanceFrequency": "1s"}}))
	out, err := list[pod](ctx, k, "Pod", SystemNamespace)
	must(err)
	for _, p := range out {
		if strings.HasPrefix(p.Metadata.Name, veleroApp+"-") {
			must(k.remove(ctx, "Pod", SystemNamespace, p.Metadata.Name)) // it looks at all when it starts
		}
	}
	must(until(ctx, 90*time.Second, "nothing cleans up", func() (bool, error) {
		l, err := list[veleroRepository](ctx, k, "BackupRepository", SystemNamespace)
		return len(l) > 0 && l[0].Status.Cleaned.After(started), err
	}))

	// With another password, Velero starts anew next to what is there.
	c.WorkloadBackup.Password = model.Ptr("another long password")
	m.Running(c)
	must(until(ctx, 30*time.Second, "the destination says nothing", func() (bool, error) {
		b.looked = time.Time{} // it would wait longer
		if err := b.look(ctx, c); err != nil && !errors.Is(err, errStarting) {
			return false, err
		}
		s := b.Status(time.Now(), func(api.BackupPlace) string { return "" })
		return len(s.Backups) == 0 && strings.Contains(model.Str(s.Destinations[0].Message), "another password"), nil
	}))
	if len(said) != 2 {
		t.Error(said)
	}
	b.close()
}

func must2(l []object, err error) []object {
	if err != nil {
		panic(err)
	}
	return l
}
