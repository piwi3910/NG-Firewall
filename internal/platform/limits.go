package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// This file keeps what runs in containers from taking what the firewall needs. The memory
// and processes for all of them together are in packaging/modules/platform/reserve.

const (
	// allPods has every container and virtual machine.
	allPods = "/sys/fs/cgroup/kubepods.slice"
	// again is how long Kubernetes gets after it was started again.
	again = 30 * time.Minute
)

// hung is how long Kubernetes may be silent before it is started again.
var hung = 5 * time.Minute

// meminfo is a variable for tests.
var meminfo = "/proc/meminfo"

// mostMemory is the limit in MB of a container without one of its own: half of the memory,
// so that one that leaks ends before the others do.
func mostMemory() int {
	b, _ := os.ReadFile(meminfo)
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "MemTotal:" {
			kb, _ := strconv.Atoi(f[1])
			// The total differs a bit between kernels. That must not replace containers.
			return max((kb/2048+128)/256*256, 256)
		}
	}
	return 1024
}

// share gives all containers together as much processor time as the services of the
// firewall when both want it. Kubernetes gives them more, the more processors there are.
func share(ctx context.Context) {
	b, err := os.ReadFile(filepath.Join(allPods, "cpu.weight"))
	if err != nil || strings.TrimSpace(string(b)) == "100" {
		return
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "set-property", "--runtime", "kubepods.slice", "CPUWeight=100", "IOWeight=50").CombinedOutput(); err != nil {
		slog.Warn("cannot limit the processor time of containers", "error", err, "output", string(out))
	}
}

// revive starts Kubernetes again when it runs but has not answered for long. Containers go
// on meanwhile. systemd only notices when it ends.
func (m *Manager) revive(ctx context.Context, err error) {
	now := time.Now()
	if !errors.Is(err, errStarting) || errors.Is(err, errFiles) || m.answered.IsZero() {
		m.answered = now
		return
	}
	if now.Sub(m.answered) < hung || now.Sub(m.revived) < again {
		return
	}
	out, err := exec.CommandContext(ctx, "systemctl", "show", "-P", "ActiveState", "-P", "ActiveEnterTimestampMonotonic", "kvguard-platform.service").Output()
	var up unix.Timespec
	if err != nil || unix.ClockGettime(unix.CLOCK_MONOTONIC, &up) != nil || !runsSince(string(out), time.Duration(up.Nano()), hung) {
		return
	}
	m.revived = now
	slog.Warn("Kubernetes does not answer, it is started again", "since", m.answered)
	m.publish("module-fault", "platform", fmt.Sprintf("Kubernetes has not answered for %d minutes and is restarted. Containers keep running", int(now.Sub(m.answered).Minutes())))
	if out, err := exec.CommandContext(ctx, "systemctl", "restart", "--no-block", "kvguard-platform.service").CombinedOutput(); err != nil {
		slog.Warn("cannot restart Kubernetes", "error", err, "output", string(out))
	}
}

// runsSince reads the state of a unit and since when it has it.
func runsSince(shown string, up, long time.Duration) bool {
	f := strings.Fields(shown)
	if len(f) != 2 || f[0] != "active" {
		return false
	}
	us, err := strconv.ParseInt(f[1], 10, 64)
	return err == nil && up-time.Duration(us)*time.Microsecond >= long
}

// The quota of Btrfs for everything that containers write. Their volumes, and the
// directory of Kubernetes with their images, own layers and messages, share the disk with
// the logs and databases of the firewall.
const group = "1/1"

// room keeps free space on the disk for the firewall.
type room struct {
	// from is a directory of the firewall on the same disk, outside what is limited. In a
	// full one, Btrfs refuses even to change its limit.
	from  string
	on    bool
	off   bool              // this disk has no quota
	full  bool              // containers wrote so much outside their volumes that Kubernetes has no room left
	slack bool              // it gets a bit more, to clean up
	ids   map[string]string // the quota group of each directory
	quota string            // where the kernel shows what each group uses

	tidying *atomic.Bool
	since   time.Time // when it was set up
}

// reserve is how much of a disk containers must leave: a tenth, 3 to 20 GB, but not more
// than a quarter. Btrfs hands out a disk in pieces of up to 1 GB, and some of those must
// always be left, see scarce.
func reserve(total int64) int64 {
	const gb = 1 << 30
	return min(max(total/10, 3*gb), 20*gb, total/4)
}

// limits returns how much may be used by volumes and by everything in the group, which also
// has the directory of Kubernetes. That one gets a bit more, so that it still works when the
// volumes are full.
func limits(total, free, volumes, all int64) (forVolumes, forAll int64) {
	r := reserve(total)
	return volumes + max(free-r, 0), all + max(free-r/2, 0)
}

func btrfs(ctx context.Context, args ...string) (string, error) {
	out, err := output(exec.CommandContext(ctx, "btrfs", args...))
	return string(out), err
}

// quotaUse is what a quota group uses right now. The list that the program btrfs shows is as
// old as the last commit of the disk, and lacks what still has to be written.
type quotaUse struct{ used, waiting, limit int64 }

func (r *room) usage(id string) (quotaUse, error) {
	var u quotaUse
	for file, to := range map[string]*int64{"referenced": &u.used, "rsv_data": &u.waiting, "max_referenced": &u.limit} {
		b, err := os.ReadFile(filepath.Join(r.quota, strings.Replace(id, "/", "_", 1), file))
		if err != nil {
			return u, err
		}
		if *to, err = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err != nil {
			return u, err
		}
	}
	return u, nil
}

// setUp makes the group and finds out where the kernel shows its use.
func (r *room) setUp(ctx context.Context, volumes, kubernetes string) error {
	r.ids, r.tidying, r.since = map[string]string{}, &atomic.Bool{}, time.Now()
	for _, dir := range []string{volumes, kubernetes} {
		out, err := btrfs(ctx, "inspect-internal", "rootid", dir)
		if err != nil {
			return err
		}
		r.ids[dir] = "0/" + strings.TrimSpace(out)
	}
	if r.ids[volumes] == r.ids[kubernetes] {
		r.off = true // an installation without volumes of its own
		return nil
	}
	uuid, err := fileSystem(volumes)
	if err != nil {
		return err
	}
	r.quota = filepath.Join("/sys/fs/btrfs", uuid, "qgroups")
	if _, err := os.Stat(r.quota); err != nil {
		// Only what is written from now on counts, which costs next to nothing.
		if _, err := btrfs(ctx, "quota", "enable", "--simple", r.from); err != nil {
			return fmt.Errorf("the disk space of apps has no limit: %w", err)
		}
	}
	if _, err := r.usage(group); err != nil {
		if _, err := btrfs(ctx, "qgroup", "create", group, r.from); err != nil {
			return err
		}
	}
	for _, id := range r.ids {
		if _, err := btrfs(ctx, "qgroup", "assign", id, group, r.from); err != nil && !strings.Contains(err.Error(), "exists") {
			return err
		}
	}
	return nil
}

// fileSystem is the identity of the Btrfs that dir is on.
func fileSystem(dir string) (string, error) {
	f, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	const info = 0x8400941f     // BTRFS_IOC_FS_INFO
	var answer [1024 / 8]uint64 // the highest device, how many there are, the identity
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), info, uintptr(unsafe.Pointer(&answer))); e != 0 {
		return "", fmt.Errorf("which Btrfs is %s on: %w", dir, e)
	}
	id := make([]byte, 0, 16)
	id = binary.NativeEndian.AppendUint64(id, answer[2])
	id = binary.NativeEndian.AppendUint64(id, answer[3])
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]), nil
}

// allocation is how Btrfs divided the disk: what is for files and how much of that is empty,
// how much the names and small files can still grow where they are, and what is for neither.
type allocation struct{ files, loose, names, open int64 }

func allocated(quota string, total int64) (allocation, error) {
	var errs []error
	read := func(file string) int64 {
		b, err := os.ReadFile(filepath.Join(filepath.Dir(quota), "allocation", file))
		if err == nil {
			var n int64
			if n, err = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
				return n
			}
		}
		errs = append(errs, err)
		return 0
	}
	files := read("data/disk_total")
	return allocation{files, read("data/total_bytes") - read("data/bytes_used"), read("metadata/total_bytes") - read("metadata/bytes_used"),
		total - files - read("metadata/disk_total") - read("system/disk_total")}, errors.Join(errs...)
}

// scarce reports how much room there is for names and small files, of which Btrfs keeps two
// copies. Without any, it makes the whole disk read-only, also when there is a lot of room
// for large files. tidy is set earlier, when moving files together can prevent that.
func (a allocation) scarce(total int64) (tidy, volumes, all bool) {
	room, r := a.names+max(a.open, 0)/2, reserve(total)
	return room < r/4 && (a.loose >= 2<<30 || a.loose >= a.files/8 && a.loose > 0), room < r/8, room < r/16
}

// commitReleased writes everything to the disk as soon as Btrfs gives up room that was for
// files. It counts that room as free at once, but can only use it after that. An app that
// empties a full disk and then writes many small files would make the disk read-only.
func commitReleased(ctx context.Context, dir string) {
	var s unix.Statfs_t
	if unix.Statfs(dir, &s) != nil || s.Type != unix.BTRFS_SUPER_MAGIC {
		return
	}
	uuid, err := fileSystem(dir)
	if err != nil {
		slog.Warn("cannot watch how the disk is divided", "error", err)
		return
	}
	before := int64(0)
	t := time.NewTicker(time.Second / 2)
	defer t.Stop()
	for {
		if a, err := allocated(filepath.Join("/sys/fs/btrfs", uuid, "qgroups"), 0); err == nil {
			if a.files < before {
				if f, err := os.Open(dir); err == nil {
					_ = unix.Syncfs(int(f.Fd()))
					_ = f.Close()
				}
			}
			before = a.files
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// settle is how long files may be moved together after a start before writing is refused.
var settle = 10 * time.Minute

// tidy moves files together, which gives back the pieces of the disk that are nearly empty.
// Btrfs itself only does that with those that are quite empty.
func (r *room) tidy() {
	if !r.tidying.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer r.tidying.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		// One at a time, as the least full ones come first.
		if _, err := btrfs(ctx, "balance", "start", "-dusage=85,limit=1", r.from); err != nil {
			slog.Warn("cannot move files together on the disk", "error", err)
		}
	}()
}

// keep sets the limits again when the free space changed for another reason than what
// counts towards them.
func (r *room) keep(ctx context.Context, volumes, kubernetes string) error {
	if r.off {
		return nil
	}
	var s unix.Statfs_t
	if err := unix.Statfs(volumes, &s); err != nil {
		return err
	}
	if s.Type != unix.BTRFS_SUPER_MAGIC {
		r.off = true
		return nil
	}
	if !r.on {
		if err := r.setUp(ctx, volumes, kubernetes); err != nil || r.off {
			return err
		}
	}
	one, err := r.usage(r.ids[volumes])
	if err != nil {
		return err
	}
	all, err := r.usage(group)
	if err != nil {
		return err
	}
	// After what is used, so that what is written in between makes the limits lower, not higher.
	if err := unix.Statfs(volumes, &s); err != nil {
		return err
	}
	total, free := int64(s.Blocks)*s.Bsize, int64(s.Bavail)*s.Bsize
	forVolumes, forAll := limits(total, free, one.used, all.used)
	a, err := allocated(r.quota, total)
	if err != nil {
		return err
	}
	tidy, scarce, very := a.scarce(total)
	if tidy {
		r.tidy()
		// A virtual machine pauses when it cannot write. On a disk that was like this already
		// when we started, that only happens if tidying up does not help.
		scarce = scarce && (very || time.Since(r.since) > settle)
	}
	// Nothing may be added then, only deleted.
	if scarce {
		forVolumes = one.used
	}
	if very {
		forAll = all.used
	}
	r.full = isFull(all, forAll)
	step := reserve(total) / 16
	if r.full {
		step = 16 << 20
		if r.slack {
			forAll = max(forAll, all.used+all.waiting+min(128<<20, max(free-reserve(total)/8, 0)))
		}
	}
	r.slack = false
	for _, l := range []struct {
		id       string
		now, new int64
	}{{r.ids[volumes], one.limit, forVolumes}, {group, all.limit, forAll}} {
		if d := l.new - l.now; r.on && max(d, -d) < step && !scarce {
			continue
		}
		if _, err := btrfs(ctx, "qgroup", "limit", strconv.FormatInt(max(l.new, 1), 10), l.id, r.from); err != nil {
			return err
		}
	}
	r.on = true
	return nil
}

// isFull reports whether the group has less than 32 MB left of its limit, or of the one it
// should have: it still is full when it only got a bit to clean up.
func isFull(all quotaUse, should int64) bool {
	return all.limit > 0 && min(all.limit, should)-all.used-all.waiting < 32<<20
}

// limit keeps what containers use away from the firewall.
func (m *Manager) limit(ctx context.Context) {
	share(ctx)
	err := m.room.keep(ctx, render.VolumesDir, render.PlatformDir)
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text != "" && text != m.unlimited {
		slog.Warn("cannot limit the disk space of containers", "error", text)
	}
	m.unlimited = text
	m.spill(ctx)
}

// pause is how long a container that filled the disk stays off.
const pause = 10 * time.Minute

// spill stops the container that wrote most outside its volumes once that left Kubernetes no
// room for its own database. Without it, Kubernetes could not even delete that container.
// The kubelet does the same at ownLayer, but there can be less room than that.
func (m *Manager) spill(ctx context.Context) {
	if !m.room.full {
		return
	}
	m.room.slack = true // only for what comes after this, when nobody else takes it
	if time.Since(m.spilled) < pause/20 {
		return // what it wrote is being deleted
	}
	worst, most := "", int64(256<<20) // less is not the reason
	for uid := range m.writers {
		if n := written(ctx, uid); n > most {
			worst, most = uid, n
		}
	}
	if worst == "" {
		return
	}
	m.spilled = time.Now()
	name := strings.TrimSuffix(m.writers[worst], "-0")
	why := fmt.Sprintf("It wrote %.1f GB outside its volumes, and the disk has no room left for apps. It starts again after %d minutes, or when you change something", float64(most)/1e9, int(pause.Minutes()))
	slog.Warn("a container is stopped, because it filled the disk outside its volumes", "container", name, "bytes", most)
	m.mu.Lock()
	if m.paused == nil {
		m.paused = map[string]paused{}
	}
	m.paused[name] = paused{m.spilled.Add(pause), why}
	m.mu.Unlock()
	endPod(worst)
	// With the room that is there now. Kubernetes then deletes what it wrote, see without.
	if err := m.room.keep(ctx, render.VolumesDir, render.PlatformDir); err != nil {
		slog.Warn("cannot make room for Kubernetes", "error", err)
	}
	m.poke()
}

// paused is a container that stays off for a while.
type paused struct {
	until time.Time
	why   string
}

// whyPaused is empty for a container that may run. The caller holds the lock.
func (m *Manager) whyPaused(name string) string {
	if p, ok := m.paused[name]; ok && time.Now().Before(p.until) {
		return p.why
	}
	return ""
}

// podGroups finds the control group of a pod.
func podGroups(uid string) []string {
	name := "kubepods*-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice"
	var out []string
	for _, p := range []string{name, "*/" + name} {
		l, _ := filepath.Glob(filepath.Join(allPods, p))
		out = append(out, l...)
	}
	return out
}

// endPod ends the programs of a pod. This service may not write to control groups.
func endPod(uid string) {
	for range 20 { // until none starts another one
		left := 0
		for _, g := range podGroups(uid) {
			procs, _ := filepath.Glob(filepath.Join(g, "*", "cgroup.procs"))
			for _, f := range procs {
				b, _ := os.ReadFile(f)
				for _, l := range strings.Fields(string(b)) {
					if pid, err := strconv.Atoi(l); err == nil && pid > 1 {
						left++
						_ = unix.Kill(pid, unix.SIGKILL)
					}
				}
			}
		}
		if left == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// written measures what the containers of a pod wrote outside their volumes.
func written(ctx context.Context, uid string) int64 {
	// What the kubelet keeps for it, without what is mounted there, and its messages.
	dirs, _ := filepath.Glob(filepath.Join("/var/lib/kubelet/pods", uid, "etc-hosts"))
	for _, p := range []string{filepath.Join("/var/lib/kubelet/pods", uid, "containers"), filepath.Join(render.PlatformDir, "pod-logs", "*_"+uid)} {
		l, _ := filepath.Glob(p)
		dirs = append(dirs, l...)
	}
	for _, g := range podGroups(uid) {
		procs, _ := filepath.Glob(filepath.Join(g, "*", "cgroup.procs"))
		for _, f := range procs {
			b, _ := os.ReadFile(f)
			pid, _, _ := strings.Cut(string(b), "\n")
			if b, _ = os.ReadFile(filepath.Join("/proc", pid, "mountinfo")); pid != "" {
				if d := upperDir(string(b)); d != "" {
					dirs = append(dirs, d)
				}
			}
		}
	}
	if len(dirs) == 0 {
		return 0
	}
	// Files that go away meanwhile make du complain, but it still counts the rest.
	out, _ := exec.CommandContext(ctx, "du", append([]string{"-sxck", "--"}, dirs...)...).Output()
	var kb int64
	for l := range strings.Lines(string(out)) {
		if n, ok := strings.CutSuffix(strings.TrimSpace(l), "\ttotal"); ok {
			kb, _ = strconv.ParseInt(n, 10, 64)
		}
	}
	return kb << 10
}

// upperDir finds in the mounts of a container where its own files are.
func upperDir(mounts string) string {
	for l := range strings.Lines(mounts) {
		f := strings.Fields(l)
		if len(f) < 10 || f[4] != "/" {
			continue
		}
		for o := range strings.SplitSeq(f[len(f)-1], ",") {
			if d, ok := strings.CutPrefix(o, "upperdir="); ok {
				return d
			}
		}
	}
	return ""
}
