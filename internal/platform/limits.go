package platform

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
	from     string
	on       bool
	off      bool // this disk has no quota
	full     bool // containers wrote so much outside their volumes that Kubernetes has no room left
	slack    bool // it gets a bit more, to clean up
	lastFree int64
	lastTime time.Time
}

// reserve is how much of a disk containers must leave: a tenth, 1 to 20 GB, but not more
// than a quarter.
func reserve(total int64) int64 {
	const gb = 1 << 30
	return min(max(total/10, gb), 20*gb, total/4)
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

// referenced reads how much each group uses from the list of Btrfs.
func referenced(shown string) map[string]int64 {
	out := map[string]int64{}
	for l := range strings.Lines(shown) {
		if f := strings.Fields(l); len(f) >= 3 && strings.Contains(f[0], "/") {
			if n, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				out[f[0]] = n
			}
		}
	}
	return out
}

// isFull reports whether the group has less than 32 MB left.
func isFull(shown string) bool {
	for l := range strings.Lines(shown) {
		if f := strings.Fields(l); len(f) >= 4 && f[0] == group {
			limit, err := strconv.ParseInt(f[3], 10, 64)
			used, _ := strconv.ParseInt(f[1], 10, 64)
			return err == nil && limit-used < 32<<20
		}
	}
	return false
}

// keep sets the limits again when the free space changed for another reason than what
// counts towards them, and now and then.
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
	total, free := int64(s.Blocks)*s.Bsize, int64(s.Bavail)*s.Bsize
	// Only then can the group be full, see limits.
	near := r.on && free < reserve(total)/2+reserve(total)/8
	if d := free - r.lastFree; r.on && !near && !r.full && max(d, -d) < reserve(total)/16 && time.Since(r.lastTime) < repeat {
		return nil
	}
	ids := []string{}
	for _, dir := range []string{volumes, kubernetes} {
		out, err := btrfs(ctx, "inspect-internal", "rootid", dir)
		if err != nil {
			return err
		}
		ids = append(ids, "0/"+strings.TrimSpace(out))
	}
	if ids[0] == ids[1] {
		r.off = true // an installation without volumes of its own
		return nil
	}
	shown, err := btrfs(ctx, "qgroup", "show", "--raw", "-r", r.from)
	if err != nil {
		// Only what is written from now on counts, which costs next to nothing.
		if _, err := btrfs(ctx, "quota", "enable", "--simple", r.from); err != nil {
			return fmt.Errorf("the disk space of apps has no limit: %w", err)
		}
		if shown, err = btrfs(ctx, "qgroup", "show", "--raw", "-r", r.from); err != nil {
			return err
		}
	}
	r.full = near && isFull(shown)
	used := referenced(shown)
	if _, ok := used[group]; !ok {
		if _, err := btrfs(ctx, "qgroup", "create", group, r.from); err != nil {
			return err
		}
	}
	for _, id := range ids {
		if r.on {
			break
		}
		if _, err := btrfs(ctx, "qgroup", "assign", id, group, r.from); err != nil && !strings.Contains(err.Error(), "exists") {
			return err
		}
	}
	if shown, err = btrfs(ctx, "qgroup", "show", "--raw", r.from); err != nil {
		return err
	}
	used = referenced(shown)
	one, all := limits(total, free, used[ids[0]], used[group])
	if r.full && r.slack {
		all = max(all, used[group]+min(128<<20, max(free-reserve(total)/8, 0)))
	}
	r.slack = false
	for id, limit := range map[string]int64{ids[0]: one, group: all} {
		if _, err := btrfs(ctx, "qgroup", "limit", strconv.FormatInt(max(limit, 1), 10), id, r.from); err != nil {
			return err
		}
	}
	r.on, r.lastFree, r.lastTime = true, free, time.Now()
	return nil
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
