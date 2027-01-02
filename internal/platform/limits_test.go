package platform

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReserve(t *testing.T) {
	const gb = int64(1) << 30
	for total, want := range map[int64]int64{2 * gb: gb / 2, 8 * gb: gb, 100 * gb: 10 * gb, 2000 * gb: 20 * gb} {
		if got := reserve(total); got != want {
			t.Errorf("reserve of %d GB: %d, want %d", total/gb, got, want)
		}
	}
	// There is room: both may grow until the reserve is left.
	if v, all := limits(100*gb, 60*gb, 20*gb, 30*gb); v != 70*gb || all != 85*gb {
		t.Errorf("limits: %d %d", v/gb, all/gb)
	}
	// Logs took it: what is there stays, but nothing may be added.
	if v, all := limits(100*gb, gb, 20*gb, 30*gb); v != 20*gb || all != 30*gb {
		t.Errorf("limits without room: %d %d", v/gb, all/gb)
	}
}

func TestReferenced(t *testing.T) {
	got := referenced("Qgroupid    Referenced    Exclusive   Path \n--------    ----------    ---------   ---- \n0/5          16384        16384   <toplevel>\n0/256     1048576            0   @volumes\n1/1       1064960            0   <0 member qgroups>\n")
	if len(got) != 3 || got["0/256"] != 1<<20 || got[group] != 1064960 {
		t.Errorf("%v", got)
	}
}

func TestMostMemory(t *testing.T) {
	defer func(f string) { meminfo = f }(meminfo)
	meminfo = filepath.Join(t.TempDir(), "meminfo")
	for text, want := range map[string]int{"MemTotal:       16384000 kB\nMemFree: 1 kB\n": 7936, "MemTotal:       16303000 kB\n": 7936, "MemTotal: 300000 kB\n": 256, "": 1024} {
		if err := os.WriteFile(meminfo, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := mostMemory(); got != want {
			t.Errorf("%q: %d, want %d", text, got, want)
		}
	}
}

func TestRunsSince(t *testing.T) {
	for shown, want := range map[string]bool{"active\n100000000\n": true, "active\n900000000\n": false, "activating\n100000000\n": false, "": false} {
		if got := runsSince(shown, 1000*time.Second, 5*time.Minute); got != want {
			t.Errorf("%q: %v", shown, got)
		}
	}
}

// Only silence after an answer, or after the first question, makes Kubernetes start again.
func TestReviveWaits(t *testing.T) {
	m := New(false)
	m.publish = func(string, string, string) { t.Error("started again") }
	m.revive(context.Background(), errStarting)
	first := m.answered
	if first.IsZero() {
		t.Fatal("the first question does not count")
	}
	m.revive(context.Background(), errStarting)
	if m.answered != first {
		t.Error("silence counts as an answer")
	}
	for _, err := range []error{nil, errFiles, errors.New("refused")} {
		m.answered = first.Add(-time.Hour)
		m.revive(context.Background(), err)
		if time.Since(m.answered) > time.Minute {
			t.Errorf("%v does not count as an answer", err)
		}
	}
}

// TestRealRoom needs root and ROOM with three mounted volumes of one small Btrfs, such as
// /mnt/volumes:/mnt/kubernetes:/mnt/log.
func TestRealRoom(t *testing.T) {
	dirs := strings.Split(os.Getenv("ROOM"), ":")
	if len(dirs) != 3 {
		t.Skip("ROOM is not set")
	}
	volumes, kubernetes := dirs[0], dirs[1]
	ctx := context.Background()
	r := room{from: dirs[2]}
	fill := func(dir string) string {
		out, _ := exec.Command("sh", "-c", "head -c 20G /dev/zero >"+dir+"/fill").CombinedOutput()
		_ = exec.Command("sync").Run()
		if err := r.keep(ctx, volumes, kubernetes); err != nil {
			t.Fatal(err)
		}
		left, _ := exec.Command("df", "-BM", "--output=size,avail", volumes).Output()
		t.Logf("%s: %s %s", dir, strings.TrimSpace(string(out)), left)
		return string(out)
	}
	if err := r.keep(ctx, volumes, kubernetes); err != nil || !r.on {
		t.Fatal(r.on, err)
	}
	for _, d := range []string{volumes, kubernetes} {
		if out := fill(d); !strings.Contains(out, "quota") {
			t.Errorf("%s has no limit: %s", d, out)
		}
	}
	// Started again, all is there already.
	r = room{from: dirs[2]}
	if err := r.keep(ctx, volumes, kubernetes); err != nil {
		t.Fatal(err)
	}
	if out := fill(volumes); !strings.Contains(out, "quota") {
		t.Errorf("no limit after a start: %s", out)
	}
	for _, d := range []string{volumes, kubernetes} {
		if err := os.Remove(d + "/fill"); err != nil {
			t.Errorf("cannot make room: %v", err)
		}
	}
}
