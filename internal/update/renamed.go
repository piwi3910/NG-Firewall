package update

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Up to the version that brought this file, everything was called ngfw. The
// update to it installs into the other system, where adopt moves what that system
// has for itself to the names of now. The system of before keeps its names, and
// both go on using the same partitions. So going back works, and so does coming
// here again. It can be repeated, and does nothing on a new installation.

const (
	formerDirs = "/var/lib/ngfw" // also the beginning of /var/lib/ngfw-volumes and so on
	formerLog  = "/var/log/ngfw"
)

// adoptFstab mounts the same partitions in the directories of now.
func adoptFstab(fstab string) (string, []string) {
	var b strings.Builder
	var dirs []string
	for line := range strings.Lines(fstab) {
		if f := strings.Fields(line); len(f) > 3 && !strings.HasPrefix(f[0], "#") {
			if rest, ok := strings.CutPrefix(f[1], formerDirs); ok && (rest == "" || rest[0] == '-') {
				dirs = append(dirs, f[1])
				line = strings.Replace(line, f[1], configDir+rest, 1)
			}
		}
		b.WriteString(line)
	}
	return b.String(), dirs
}

// adopt works on the system in root, which is / except in tests.
func adopt(root string) error {
	in := func(p string) string { return filepath.Join(root, p) }
	b, err := os.ReadFile(in("/etc/fstab"))
	if err != nil {
		return err
	}
	fstab, dirs := adoptFstab(string(b))
	if len(dirs) == 0 {
		return nil
	}
	for _, d := range dirs {
		mode := fs.FileMode(0o700)
		if fi, err := os.Stat(in(d)); err == nil {
			mode = fi.Mode().Perm()
		}
		to := in(configDir + strings.TrimPrefix(d, formerDirs))
		if err := errors.Join(os.MkdirAll(to, mode), os.Chmod(to, mode)); err != nil {
			return err
		}
	}
	// What root wrote, such as arguments of the kernel. The control service makes
	// the rest again.
	own, err := os.ReadDir(in("/etc/ngfw"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, f := range own {
		if !f.Type().IsRegular() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(in("/etc/ngfw"), f.Name()))
		if err != nil {
			return err
		}
		fi, err := f.Info()
		if err != nil {
			return err
		}
		if err := errors.Join(os.MkdirAll(in("/etc/kvguard"), 0o755), store.Write(filepath.Join(in("/etc/kvguard"), f.Name()), b, fi.Mode().Perm())); err != nil {
			return err
		}
	}
	// These are on the partition of the system, so they can move.
	for _, d := range []string{"-snmp", "-watchdog"} {
		if err := os.Rename(in(formerDirs+d), in(configDir+d)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(in("/var/cache/ngfw"), in("/var/cache/kvguard")); err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrExist) {
		return err
	}
	// Both systems write the same log.
	log := in(filepath.Dir(logFile))
	if _, err := os.Lstat(log); errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Stat(in(formerLog)); err == nil {
			if err := os.Symlink(filepath.Base(formerLog), log); err != nil {
				return err
			}
		}
	}
	for link, to := range map[string]string{"/boot/grub": grubDir, "/usr/sbin/update-grub": "/usr/lib/kvguard/update-grub"} {
		if old, err := os.Readlink(in(link)); err != nil || !strings.Contains(old, "/ngfw/") {
			continue
		}
		if err := errors.Join(os.Remove(in(link)), os.Symlink(to, in(link))); err != nil {
			return err
		}
	}
	// What starts services that are gone.
	old, err := filepath.Glob(in("/etc/systemd/system/*.wants/ngfw*"))
	if err != nil {
		return err
	}
	for _, f := range old {
		if err := os.Remove(f); err != nil {
			return err
		}
	}
	login := in("/etc/pam.d/login")
	if b, err := os.ReadFile(login); err == nil {
		if err := store.Write(login, []byte(strings.ReplaceAll(string(b), "/usr/lib/ngfw/ngfw-login", "/usr/lib/kvguard/kvguard-login")), 0o644); err != nil {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	// Last, because it says whether all this was done.
	return store.Write(in("/etc/fstab"), []byte(fstab), 0o644)
}
