package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/offsite"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// TestRealBackup backs up a running virtual machine and a container with the real Velero,
// breaks both and brings them back. It needs what test/machines/backup.sh makes, besides
// what TestRealMachine does. KVGUARD_PLACE is the destination, as in the configuration.
func TestRealBackup(t *testing.T) {
	image, where := os.Getenv("MACHINE_IMAGE"), os.Getenv("KVGUARD_PLACE")
	if image == "" || where == "" {
		t.Skip("MACHINE_IMAGE or KVGUARD_PLACE is not set")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var place api.BackupPlace
	must(json.Unmarshal([]byte(where), &place))
	key := t.TempDir() + "/key"
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	public, err := os.ReadFile(key + ".pub")
	must(err)
	c := model.Config{
		Interfaces: labPorts(),
		VirtualMachines: &[]api.VirtualMachine{{Name: "debian", Interface: "vms", Address: "192.168.50.10", Uuid: model.Ptr("6f1e1a52-8d4b-4c0e-9a55-0d6b5f2b8a11"),
			MemoryMb: model.Ptr(1024), Cpus: model.Ptr(1), DiskGb: model.Ptr(8), Image: &image, Login: model.Ptr("me"), SshKeys: &[]string{strings.TrimSpace(string(public))}}},
		Containers: &[]api.Container{{Name: "page", Image: render.PauseImage, Interface: "vms", Address: "192.168.50.11", Volumes: &[]string{"/data"}}},
		WorkloadBackup: &api.WorkloadBackup{Password: model.Ptr("a long password"), Destinations: &[]api.BackupPlace{place},
			Schedules: &[]api.WorkloadBackupSchedule{{Name: "nightly", Destination: place.Name, Days: &[]api.WorkloadBackupScheduleDays{"monday"}, Time: model.Ptr("02:30")}}},
	}
	l := newLab(t, key)
	b := l.m.UseBackups(filepath.Join(t.TempDir(), "backups.json"), offsite.New(filepath.Join(t.TempDir(), "offsite.json"), noEngine{}))
	l.use(c)
	l.m.Entered(c)
	l.start()
	go b.Run(t.Context())
	inside := func(command string) string {
		s, err := l.inside("192.168.50.10", command)
		if err != nil {
			return ""
		}
		return s
	}
	status := func() api.WorkloadBackupStatus {
		return b.Status(time.Now(), func(api.BackupPlace) string { return "" })
	}
	l.wait("the machine lets me in", 12*time.Minute, func() bool { return inside("hostname") == "debian" })
	l.wait("the destination is there", 4*time.Minute, func() bool {
		return status().Destinations[0].State == api.WorkloadDestinationStatusStateAvailable
	})
	said := ""
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("the last answer about the guest agent:", said)
		}
	})
	l.wait("the guest agent is there", 5*time.Minute, func() bool {
		// Debian starts it only when the computer starts.
		said, err = l.inside("192.168.50.10", "(sudo apt-get update -q && sudo apt-get install -y -q qemu-guest-agent && sudo systemctl start qemu-guest-agent) 2>&1 | tail -20; ls /dev/virtio-ports; systemctl is-active qemu-guest-agent")
		return err == nil
	})
	page := filepath.Join(render.VolumesDir, "page/data/page")
	must(os.WriteFile(page, []byte("first"), 0o600))
	// It stays in the memory of the machine unless the backup asks for it.
	if inside("sudo sysctl -qw vm.dirty_writeback_centisecs=0 vm.dirty_expire_centisecs=360000; echo first | sudo tee /root/page") != "first" {
		t.Fatal("the machine does not write")
	}
	must(b.Start("nightly"))
	l.wait("the backup is complete", 15*time.Minute, func() bool {
		s := status()
		if s.Schedules[0].Error != nil {
			t.Fatal(*s.Schedules[0].Error)
		}
		return s.Running == nil && len(s.Backups) == 1 && s.Backups[0].State == api.StoredWorkloadBackupStateComplete
	})
	stored := status().Backups[0]
	v, _ := json.Marshal(stored)
	t.Logf("%s", v)
	for _, s := range l.m.Modules() {
		if s.MemoryBytes != nil {
			t.Logf("%s: %d MB", s.Name, *s.MemoryBytes>>20)
		}
	}

	boot := inside("cat /proc/sys/kernel/random/boot_id")
	if inside("echo second | sudo tee /root/page; sync") != "second" {
		t.Fatal("the machine does not go on after the backup")
	}
	must(os.WriteFile(page, []byte("second"), 0o600))
	for _, n := range []string{"page", "debian"} {
		must(b.Restore(stored.Id, n, n))
	}
	l.wait("both are restored", 15*time.Minute, func() bool {
		s := status()
		return s.Running == nil && s.Waiting == nil
	})
	if v, err := os.ReadFile(page); string(v) != "first" {
		t.Errorf("the container has %q, %v", v, err)
	}
	now := ""
	l.wait("the machine is back", 8*time.Minute, func() bool {
		now = inside("cat /proc/sys/kernel/random/boot_id; sudo cat /root/page")
		return now != "" && !strings.Contains(now, boot)
	})
	if !strings.Contains(now, "first") {
		t.Errorf("the machine has %q", now)
	}
	l.wait("both run", 3*time.Minute, func() bool {
		for _, s := range l.m.Modules() {
			if s.Name == backupModule && s.State != api.ModuleStateRunning {
				return false
			}
		}
		return l.m.Machines()[0].State == api.ModuleStateRunning
	})

	// Off, it is gone.
	c.WorkloadBackup.Disabled = model.Ptr(true)
	l.use(c)
	l.wait("Velero is gone", 3*time.Minute, func() bool {
		k, err := b.client()
		if err != nil {
			return false
		}
		pods, err := k.pods(t.Context(), SystemNamespace)
		return err == nil && !slices.ContainsFunc(pods, func(p pod) bool { return p.Status.Phase == "Running" })
	})
}
