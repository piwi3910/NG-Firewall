package update

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// shared are directories that all systems use together. Going back to an
// earlier system must not take away logs or data of the user.
var shared = []struct{ subvolume, dir string }{
	{"@log", "/var/log"},
	{"@volumes", "/var/lib/ngfw-volumes"},
	{"@bastion", "/var/lib/ngfw-bastion"},
	{"@updates", Dir},
}

// root is where the running system comes from.
type root struct {
	device string // such as /dev/sda3
	id     string // UUID of the file system
	system string // the subvolume
}

func run(name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	var out, bad bytes.Buffer
	c.Stdout, c.Stderr = &out, &bad
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(bad.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func findRoot() (root, error) {
	out, err := run("findmnt", "-nro", "FSTYPE,UUID,SOURCE", "/")
	if err != nil {
		return root{}, err
	}
	f := strings.Fields(out)
	if len(f) != 3 || f[0] != "btrfs" {
		return root{}, errors.New("the system is not on a Btrfs file system")
	}
	device, sub, ok := strings.Cut(strings.TrimSuffix(f[2], "]"), "[/")
	if !ok || sub == "" || strings.Contains(sub, "/") {
		return root{}, errors.New("the system is not in a Btrfs subvolume")
	}
	return root{device, f[1], sub}, nil
}

// mountDisk makes all subvolumes visible in a directory.
func (r root) mountDisk() (dir string, unmount func(), err error) {
	if dir, err = os.MkdirTemp("/run", "ngfw-disk."); err != nil {
		return "", nil, err
	}
	if _, err := run("mount", "-t", "btrfs", "-o", "subvolid=5", r.device, dir); err != nil {
		_ = os.Remove(dir)
		return "", nil, err
	}
	return dir, func() {
		if unix.Unmount(dir, 0) == nil {
			_ = os.Remove(dir)
		}
	}, nil
}

func versionOf(dir string) (string, error) {
	return run("dpkg-query", "--admindir="+filepath.Join(dir, "var/lib/dpkg"), "-W", "-f", "${Version}", "ngfw")
}

func freeSpace(dir string) (int64, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return int64(s.Bavail) * s.Bsize, nil
}

// kept is what stays in configDir when the configuration is replaced.
var kept = map[string]bool{"boot": true, "lost+found": true}

// saveConfig keeps a copy of the configuration for a system, as it was when that
// system stopped using it.
func saveConfig(system string) error {
	to := savedDir(system)
	part := to + ".part"
	if err := errors.Join(os.RemoveAll(part), os.MkdirAll(part, 0o700)); err != nil {
		return err
	}
	if err := copyConfig(configDir, part); err != nil {
		return err
	}
	if err := errors.Join(os.RemoveAll(to), os.Rename(part, to)); err != nil {
		return err
	}
	unix.Sync()
	return nil
}

func copyConfig(from, to string) error {
	es, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	for _, e := range es {
		if kept[e.Name()] {
			continue
		}
		if _, err := run("cp", "-a", "--", filepath.Join(from, e.Name()), to+"/"); err != nil {
			return err
		}
	}
	return nil
}

// restoreConfig puts the saved copy back, if there is one. It can be repeated
// when the power goes in the middle.
func restoreConfig(system string) (bool, error) {
	from := savedDir(system)
	if _, err := os.Stat(from); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	es, err := os.ReadDir(configDir)
	if err != nil {
		return false, err
	}
	for _, e := range es {
		if !kept[e.Name()] {
			if err := os.RemoveAll(filepath.Join(configDir, e.Name())); err != nil {
				return false, err
			}
		}
	}
	if err := copyConfig(from, configDir); err != nil {
		return false, err
	}
	return true, settle(configDir)
}
