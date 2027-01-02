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
	if d := free - r.lastFree; r.on && max(d, -d) < reserve(total)/16 && time.Since(r.lastTime) < repeat {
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
	shown, err := btrfs(ctx, "qgroup", "show", "--raw", r.from)
	if err != nil {
		// Only what is written from now on counts, which costs next to nothing.
		if _, err := btrfs(ctx, "quota", "enable", "--simple", r.from); err != nil {
			return fmt.Errorf("the disk space of apps has no limit: %w", err)
		}
		if shown, err = btrfs(ctx, "qgroup", "show", "--raw", r.from); err != nil {
			return err
		}
	}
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
}
