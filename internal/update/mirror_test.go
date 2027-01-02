package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestNewestEnv(t *testing.T) {
	stale := grubEnv{envNumber: "3", envGood: "a", envTrial: "b", envTried: "1"}
	fresh := grubEnv{envNumber: "12", envGood: "b"}
	if e := newestEnv([]grubEnv{stale, fresh}); e[envGood] != "b" || e[envTrial] != "" {
		t.Errorf("a drive that was away decides: %v", e)
	}
	// The boot loader may have written to one drive only.
	x, y := grubEnv{envNumber: "4", envGood: "a", envTrial: "b"}, grubEnv{envNumber: "4", envGood: "a", envTrial: "b", envTried: "1"}
	for _, all := range [][]grubEnv{{x, y}, {y, x}} {
		if e := newestEnv(all); e[envTried] != "1" {
			t.Errorf("the trial would start again: %v", e)
		}
	}
}

func TestWriteEnv(t *testing.T) {
	dir := t.TempDir()
	for _, e := range []grubEnv{{envGood: "a", envTrial: "b"}, {envGood: "b"}} {
		b, err := e.bytes()
		if err != nil {
			t.Fatal(err)
		}
		if err := writeEnv(dir, b); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "ngfw/grubenv"))
	if e := parseEnv(b); len(b) != envSize || e[envGood] != "b" || e[envTrial] != "" {
		t.Errorf("%d bytes: %v", len(b), e)
	}
}

func TestMirroredFstab(t *testing.T) {
	const fstab = "# / was on /dev/vda3 during installation\nUUID=ab-cd / ext4 errors=remount-ro 0 1\n# /boot/efi was on /dev/vda1 during installation\nUUID=12-34 /boot/efi vfat umask=0077 0 1\nUUID=c0 /var/lib/kvguard ext4 defaults 0 2\nUUID=da-7a /var/log btrfs subvol=@log 0 0\n"
	want := "# / was on /dev/vda3 during installation\nUUID=new / ext4 errors=remount-ro 0 1\nUUID=c1 /var/lib/kvguard ext4 defaults 0 2\nUUID=da-7a /var/log btrfs subvol=@log,x-systemd.device-bound=no 0 0\n"
	if got := mirroredFstab(fstab, map[string]string{"ab-cd": "new", "c0": "c1"}); got != want {
		t.Error(got)
	}
}

func TestMirrorMenu(t *testing.T) {
	systems := []System{{Name: "a", Version: "1"}, {Name: "b", Version: "2"}}
	l := testLayout
	l.Next = "c0nf-19"
	first := menu(l, "a", "", systems)
	l = testLayout
	l.Mirror = &mirror{Drives: []member{{FS: "AAAA-0001"}, {FS: "AAAA-0002"}}}
	both := menu(l, "a", "", systems)
	if !strings.Contains(first, "--id 'mirror'") || !strings.Contains(first, "'c0nf-19'") || strings.Contains(first, "insmod fat") {
		t.Error(first)
	}
	if strings.Count(both, "in AAAA-0001 AAAA-0002;") != 2 || strings.Contains(both, "--id 'mirror'") {
		t.Error(both)
	}
	check, err := exec.LookPath("grub-script-check")
	if err != nil {
		t.Skip("no grub-script-check")
	}
	for _, m := range []string{first, both} {
		c := exec.Command(check)
		c.Stdin = strings.NewReader(m)
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("%v: %s", err, out)
		}
	}
}

func TestDriveStates(t *testing.T) {
	for words, want := range map[string]api.DriveState{
		"in_sync": driveGood, "in_sync,write_error": driveGood, "spare": driveRebuilding, "faulty": driveFailed, "faulty,in_sync": driveFailed, "": driveFailed,
	} {
		if got := memberState(words); got != want {
			t.Errorf("%q: %s", words, got)
		}
	}
	if synced("25 / 100") != 0.25 || synced("none") != 0 || synced("delayed") != 0 {
		t.Error("the progress is wrong")
	}
	good, bad := drive{state: driveGood}, drive{state: driveMissing}
	m := &mirror{}
	if m.state([]drive{good, good}) != api.DriveStatusStateMirrored || m.state([]drive{good, bad}) != api.DriveStatusStateDegraded || m.state([]drive{good}) != api.DriveStatusStateDegraded {
		t.Error("the sum of the drives is wrong")
	}
}

func TestPartitions(t *testing.T) {
	if partOf("/dev/sda", 3) != "/dev/sda3" || partOf("/dev/nvme0n1", 3) != "/dev/nvme0n1p3" {
		t.Error("wrong names of partitions")
	}
	sizes := map[string]int64{slotA: 5000, slotB: 5000, "config": 1000, "data": 4000}
	if got := needs(sizes); got != 512+1+2+15000+4*overheadMiB {
		t.Errorf("needs %d MiB", got)
	}
	if n := strings.Count(partitionTable(sizes), "\nsize="); n != 6 {
		t.Errorf("%d partitions", n)
	}
	list := "BootCurrent: 0003\nTimeout: 0 seconds\nBootOrder: 0003,0000\nBoot0000* UiApp\tFvVol(7cb8)\nBoot0003* debian\tHD(1,GPT)\nBoot0004* NG Firewall drive 2\tHD(1,GPT)\nBoot000A  Windows\tHD(1,GPT)\n"
	if got := strings.Join(firmwareEntries(list), " "); got != "0003 0004" {
		t.Error(got)
	}
}
