package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Directories next to the data of containers and machines. No container can have such a name.
const (
	backupDir   = ".backup"
	restoredDir = ".restore"
	replaced    = ".replaced-"
)

// snapshotDir is always the same, because a volume of Kubernetes cannot get another path.
func snapshotDir(root string) string { return filepath.Join(root, backupDir, "now") }

func command(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// isSubvolume reports whether Btrfs can make a snapshot of dir.
func isSubvolume(dir string) bool {
	var f unix.Statfs_t
	var s unix.Stat_t
	return unix.Statfs(dir, &f) == nil && f.Type == unix.BTRFS_SUPER_MAGIC && unix.Stat(dir, &s) == nil && s.Ino == 256
}

// snapshot makes a copy of the data of l at one moment, and says what could not be in it
// and why. On Btrfs this takes no time and no space.
func snapshot(ctx context.Context, root string, l []saved) (missing map[string]string, err error) {
	missing = map[string]string{}
	if err := dropSnapshot(ctx, root); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(root, backupDir), 0o700); err != nil {
		return nil, err
	}
	to := snapshotDir(root)
	whole := isSubvolume(root)
	if whole {
		if err := command(ctx, "btrfs", "subvolume", "snapshot", root, to); err != nil {
			return nil, err
		}
	} else if err := os.Mkdir(to, 0o700); err != nil {
		return nil, err
	}
	for _, x := range l {
		name := x.name()
		from, dir := filepath.Join(root, name), filepath.Join(to, name)
		if !whole {
			if x.Machine != nil {
				missing[name] = "Its disks can only be backed up while it runs on a data partition with Btrfs, which a firewall installed from our image has"
				continue
			}
			if _, err := os.Stat(from); err == nil {
				if err := command(ctx, "cp", "-a", "--reflink=auto", from, dir); err != nil {
					return nil, err
				}
			}
		}
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			if x.Machine != nil {
				missing[name] = "It has no disks yet"
				continue
			}
			// It keeps no files, so there are only its settings.
			if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // as Kubernetes makes them
				return nil, err
			}
		}
		if x.Machine != nil {
			if err := withoutDownloads(dir); err != nil {
				return nil, err
			}
		}
	}
	return missing, nil
}

// withoutDownloads takes out of a snapshot what the firewall can download again.
func withoutDownloads(dir string) error {
	l, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, d := range l {
		if strings.HasPrefix(d.Name(), "disk:"+model.InstallerDisk) {
			if err := os.RemoveAll(filepath.Join(dir, d.Name())); err != nil {
				return err
			}
			continue
		}
		for _, end := range []string{"*.download", "*.new"} {
			half, _ := filepath.Glob(filepath.Join(dir, d.Name(), end))
			for _, f := range half {
				if err := os.Remove(f); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func dropSnapshot(ctx context.Context, root string) error {
	dir := snapshotDir(root)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if isSubvolume(dir) {
		return command(ctx, "btrfs", "subvolume", "delete", dir)
	}
	return os.RemoveAll(dir)
}

// exchange puts restored data in the place of what is there. If that fails, or is
// interrupted, tidy puts the earlier data back.
func exchange(root, name string) error {
	now, old := filepath.Join(root, name), filepath.Join(root, replaced+name)
	if err := os.Rename(now, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(filepath.Join(root, restoredDir, name), now); err != nil {
		_ = os.Rename(old, now)
		return err
	}
	return nil
}

// tidy takes away what a restore left that was interrupted.
func tidy(root string) error {
	if err := os.RemoveAll(filepath.Join(root, restoredDir)); err != nil {
		return err
	}
	l, err := filepath.Glob(filepath.Join(root, replaced+"*"))
	if err != nil {
		return err
	}
	for _, old := range l {
		now := filepath.Join(root, strings.TrimPrefix(filepath.Base(old), replaced))
		if _, err := os.Lstat(now); errors.Is(err, fs.ErrNotExist) {
			err = os.Rename(old, now)
			if err != nil {
				return err
			}
			continue
		}
		if err := os.RemoveAll(old); err != nil {
			return err
		}
	}
	return nil
}
