package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestReserve(t *testing.T) {
	const gb = int64(1) << 30
	for total, want := range map[int64]int64{2 * gb: gb / 2, 8 * gb: 2 * gb, 16 * gb: 3 * gb, 100 * gb: 10 * gb, 2000 * gb: 20 * gb} {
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

func TestScarce(t *testing.T) {
	const gb = int64(1) << 30
	for _, x := range []struct {
		a                  allocation
		tidy, volumes, all bool
	}{
		{allocation{files: 90 * gb, loose: 50 * gb, names: gb / 4, open: 8 * gb}, false, false, false},
		{allocation{files: 96 * gb, loose: 50 * gb, names: gb / 4, open: 3 * gb}, true, false, false},
		{allocation{files: 98 * gb, loose: 50 * gb, names: gb / 4, open: gb}, true, true, false},
		{allocation{files: 98 * gb, loose: gb, names: gb / 4, open: gb}, false, true, false},
		{allocation{files: 99 * gb, loose: 50 * gb, names: gb / 4}, true, true, true},
		{allocation{files: 99 * gb, names: 3 * gb, open: -1}, false, false, false}, // enough where they are
	} {
		if tidy, v, all := x.a.scarce(100 * gb); tidy != x.tidy || v != x.volumes || all != x.all {
			t.Errorf("%+v: %v %v %v", x.a, tidy, v, all)
		}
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

func TestSpill(t *testing.T) {
	mounts := "612 480 0:77 / / rw,relatime - overlay overlay rw,lowerdir=/p/1/fs,upperdir=/p/9/fs,workdir=/p/9/work\n613 612 0:78 / /proc rw - proc proc rw\n"
	if got := upperDir(mounts); got != "/p/9/fs" {
		t.Errorf("%q", got)
	}
	const mb = 1 << 20
	for _, x := range []struct {
		all    quotaUse
		should int64
		want   bool
	}{
		{quotaUse{1000 * mb, 0, 1010 * mb}, 1010 * mb, true},
		{quotaUse{100 * mb, 900 * mb, 1010 * mb}, 1010 * mb, true}, // not written yet, but it counts
		{quotaUse{1000 * mb, 0, 1128 * mb}, 1010 * mb, true},       // it got a bit to clean up
		{quotaUse{1000 * mb, 0, 1010 * mb}, 2000 * mb, true},
		{quotaUse{1000 * mb, 0, 2000 * mb}, 2000 * mb, false},
		{quotaUse{1000 * mb, 0, 0}, 1010 * mb, false},
	} {
		if got := isFull(x.all, x.should); got != x.want {
			t.Errorf("%+v: %v", x, got)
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
	if err := os.MkdirAll(volumes+"/full/data", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{volumes, kubernetes} {
		if out := fill(d); !strings.Contains(out, "quota") {
			t.Errorf("%s has no limit: %s", d, out)
		}
	}
	if err := r.keep(ctx, volumes, kubernetes); err != nil {
		t.Fatal(err)
	}
	// It writes in bursts, which reach the disk much later.
	_ = os.Remove(kubernetes + "/fill")
	_ = exec.Command("sync").Run()
	keep := func() {
		if err := r.keep(ctx, volumes, kubernetes); err != nil {
			t.Fatal(err)
		}
	}
	keep()
	if r.full {
		t.Error("it is not full any more")
	}
	_ = exec.Command("sh", "-c", "for i in $(seq 40); do head -c 100M /dev/urandom >"+kubernetes+"/burst$i; done").Run()
	if keep(); !r.full {
		t.Error("nobody noticed a burst")
	}
	_ = exec.Command("sh", "-c", "rm "+kubernetes+"/burst*").Run()
	fill(kubernetes)
	// Kubernetes gets a bit to clean up with, and no more than that.
	if err := os.WriteFile(kubernetes+"/state", make([]byte, 1<<20), 0o600); err == nil {
		t.Error("there was still room")
	}
	if !r.full {
		t.Error("nobody noticed that it is full")
	}
	r.slack = true
	if err := r.keep(ctx, volumes, kubernetes); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kubernetes+"/state", make([]byte, 50<<20), 0o600); err != nil {
		t.Errorf("no room to clean up: %v", err)
	}
	// Started again, all is there already.
	r = room{from: dirs[2]}
	if err := r.keep(ctx, volumes, kubernetes); err != nil {
		t.Fatal(err)
	}
	if out := fill(volumes); !strings.Contains(out, "quota") {
		t.Errorf("no limit after a start: %s", out)
	}
	for i := range 100000 { // until not even a name fits
		if os.WriteFile(fmt.Sprintf("%s/full/data/%d", volumes, i), make([]byte, 1500), 0o600) != nil {
			break
		}
	}
	if err := DeleteData(volumes, "full", ""); err != nil {
		t.Errorf("the data of an app that filled the disk stays: %v", err)
	}
	for _, d := range []string{volumes, kubernetes} {
		if err := os.Remove(d + "/fill"); err != nil {
			t.Errorf("cannot make room: %v", err)
		}
	}
}

// A container that filled the disk stays off until the time is over or something changes.
func TestPause(t *testing.T) {
	m := New(false)
	c := model.Config{Containers: &[]api.Container{{Name: "bad"}, {Name: "good"}}}
	m.Running(c)
	m.paused = map[string]paused{"bad": {time.Now().Add(time.Minute), "It wrote too much"}, "good": {time.Now().Add(-time.Minute), "Before"}}
	l := *m.without(c).Containers
	if !model.Bool(l[0].Disabled) || model.Bool(l[1].Disabled) || model.Bool((*c.Containers)[0].Disabled) {
		t.Errorf("%+v", l)
	}
	m.judge(context.Background(), m.without(c), nil, errFiles)
	if s, _ := m.State("bad"); s.State != api.ModuleStateFault || model.Str(s.Message) != "It wrote too much" {
		t.Errorf("%+v", s)
	}
	m.Running(c)
	if l := *m.without(c).Containers; model.Bool(l[0].Disabled) {
		t.Error("it stays off after a change")
	}
}
