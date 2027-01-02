package update

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// AddVolumes gives the running system the directories of its own on the data
// partition that came with a newer version. Only a new installation has them from
// the start. The package runs it when it is updated in the running system.
func AddVolumes() error {
	r, err := findRoot()
	if errors.Is(err, errLayout) {
		return nil // the installer is not done yet
	} else if err != nil {
		return err
	}
	return r.addVolumes(false)
}

// lacking adds what a system does not mount yet to its fstab, and returns that.
// A system that was changed by an earlier version, which did not know a volume,
// may have the one of the other system.
func lacking(fstab, system string, l layout) (string, []volume) {
	var missing []volume
	for _, v := range ownOf(system) {
		var b strings.Builder
		found := false
		for line := range strings.Lines(fstab) {
			if f := strings.Fields(line); len(f) > 3 && f[1] == v.dir && !strings.HasPrefix(f[0], "#") {
				if !slices.Contains(strings.Split(f[3], ","), "subvol="+v.subvolume) {
					continue
				}
				found = true
			}
			b.WriteString(line)
		}
		if !found {
			missing = append(missing, v)
			fstab = strings.TrimRight(b.String(), "\n") + "\n" + v.line(l)
		}
	}
	return fstab, missing
}

// addVolumes makes and mounts what is missing. At the start nothing uses the
// directories yet, so files that are there already can move.
func (r root) addVolumes(starting bool) (err error) {
	if r.Data.FS == "" || !DiskReady() {
		return nil // a first start sets this up
	}
	b, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return err
	}
	fstab, missing := lacking(string(b), r.system, r.layout)
	if len(missing) == 0 {
		return nil
	}
	disk, unmount, err := r.mountData()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unmount()) }()
	for _, v := range missing {
		files, err := os.ReadDir(v.dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if len(files) > 0 && !starting {
			slog.Info("the next start moves this to the data partition", "directory", v.dir)
			return nil
		}
	}
	for _, v := range missing {
		if err := v.add(disk); err != nil {
			return fmt.Errorf("%s: %w", v.dir, err)
		}
	}
	unix.Sync()
	// Only now, because a start needs everything that is in it.
	if err := store.Write("/etc/fstab", []byte(fstab), 0o644); err != nil {
		return err
	}
	for _, v := range missing {
		if _, err := run("mount", v.dir); err != nil {
			return err
		}
	}
	return nil
}

func (v volume) add(disk string) error {
	to := filepath.Join(disk, v.subvolume)
	// What an earlier try or an earlier version left there.
	if err := deleteSubvolume(to); err != nil {
		return err
	}
	if _, err := run("btrfs", "subvolume", "create", to); err != nil {
		return err
	}
	if _, err := os.Stat(v.dir); errors.Is(err, os.ErrNotExist) {
		if err := errors.Join(os.Mkdir(v.dir, v.mode), os.Chmod(v.dir, v.mode)); err != nil { //nolint:gosec // some are for everybody
			return err
		}
	}
	// Also takes over the owner and mode of the directory itself.
	_, err := run("cp", "-aT", v.dir, to)
	return err
}
