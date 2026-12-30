package update

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/piwi3910/NG-Firewall/internal/store"
)

// room is what must stay free besides the unpacked and installed packages.
const room = 1 << 30

var unsafeRE = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

// Install makes a copy of the running system and brings it to the version of
// the update in Dir. The running system stays as it is.
func Install() (name string, err error) {
	report := func(percent int) { _ = Job{Step: StepInstall, Percent: percent}.save() }
	report(0)
	r, err := findRoot()
	if err != nil {
		return "", err
	}
	s, err := readState()
	if err != nil {
		return "", err
	}
	env, err := readEnv()
	if err != nil {
		return "", err
	}
	if s.Trial != nil || env[envGood] != r.system {
		return "", errors.New("the running version has not proven itself yet. Try again in a few minutes")
	}
	m, err := unpack(func(done, all int64) { report(int(done * 20 / max(all, 1))) })
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(packagesDir())
	if now, err := versionOf("/"); err != nil {
		return "", err
	} else if !newer(m.Version, now) {
		return "", fmt.Errorf("version %s is not newer than the running version %s", m.Version, now)
	}
	disk, unmount, err := r.mountDisk()
	if err != nil {
		return "", err
	}
	defer unmount()
	// Only the running system is worth keeping: it becomes the one to go
	// back to.
	if err := forget(disk, r, &s); err != nil {
		return "", err
	}
	name = "@" + unsafeRE.ReplaceAllString(m.Version, "-") + "-" + strconv.FormatInt(time.Now().Unix(), 10)
	target := filepath.Join(disk, name)
	if _, err := run("btrfs", "subvolume", "snapshot", filepath.Join(disk, r.system), target); err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			if _, e := run("btrfs", "subvolume", "delete", target); e != nil {
				err = errors.Join(err, e)
			}
		}
	}()
	report(25)
	if err := installIn(r, name, m, func(p int) { report(25 + p*70/100) }); err != nil {
		return "", err
	}
	version, err := versionOf(target)
	if err != nil {
		return "", err
	}
	if version != m.Version {
		return "", fmt.Errorf("the update has version %s inside instead of %s", version, m.Version)
	}
	unix.Sync()
	s.Systems = append(s.Systems, System{Name: name, Version: version, Installed: time.Now()})
	return name, errors.Join(s.save(), writeMenu(r, s.Systems))
}

// InstallAndStart installs the update, and restarts into it if start is set.
func InstallAndStart(start bool) error {
	name, err := Install()
	if err != nil || !start {
		return err
	}
	return Start(name)
}

func unpack(progress func(done, all int64)) (Manifest, error) {
	var m Manifest
	keys, err := Keys(KeyDir)
	if err != nil {
		return m, err
	}
	f, err := os.Open(filepath.Join(Dir, UpdateFile))
	if err != nil {
		return m, err
	}
	defer f.Close()
	if m, err = ReadManifest(f, keys); err != nil {
		return m, err
	}
	if arch, err := run("dpkg", "--print-architecture"); err != nil {
		return m, err
	} else if arch != m.Architecture {
		return m, fmt.Errorf("the update is for %s, but this firewall is %s", m.Architecture, arch)
	}
	// Installed, packages are about three times as large.
	free, err := freeSpace(Dir)
	if err != nil {
		return m, err
	}
	if need := m.Size()*4 + room; free < need {
		return m, fmt.Errorf("the disk has %d MB free, and the update needs %d MB", free>>20, need>>20)
	}
	if err := errors.Join(os.RemoveAll(packagesDir()), os.MkdirAll(packagesDir(), 0o755)); err != nil {
		return m, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return m, err
	}
	all := m.Size()
	m, err = Unpack(f, keys, packagesDir(), func(done int64) { progress(done, all) })
	if err != nil {
		_ = os.RemoveAll(packagesDir())
	}
	return m, err
}

// forget deletes all systems but the running one.
func forget(disk string, r root, s *State) error {
	var keep []System
	for _, x := range s.Systems {
		if x.Name == r.system {
			keep = append(keep, x)
			continue
		}
		if _, err := os.Stat(filepath.Join(disk, x.Name)); err == nil {
			if _, err := run("btrfs", "subvolume", "delete", "--commit-after", filepath.Join(disk, x.Name)); err != nil {
				return err
			}
		}
		if err := os.RemoveAll(savedDir(x.Name)); err != nil {
			return err
		}
	}
	s.Systems = keep
	return errors.Join(writeMenu(r, keep), s.save())
}

const sources = "deb [trusted=yes] file:/run/update ./\n"

// installIn runs the package manager in the new system. It sees only the
// packages of the update, no disks, and neither the network nor the services
// of the running system.
func installIn(r root, system string, m Manifest, progress func(int)) (err error) {
	at, err := os.MkdirTemp("/run", "ngfw-new.")
	if err != nil {
		return err
	}
	var mounted []string
	defer func() {
		for i := len(mounted) - 1; i >= 0; i-- {
			if e := unix.Unmount(mounted[i], unix.MNT_DETACH); e != nil && err == nil {
				err = fmt.Errorf("unmounting %s: %w", mounted[i], e)
			}
		}
		_ = os.Remove(at)
	}()
	mount := func(source, dir, kind string, flags uintptr, data string) error {
		p := filepath.Join(at, dir)
		if err := os.MkdirAll(p, 0o755); err != nil {
			return err
		}
		if err := unix.Mount(source, p, kind, flags, data); err != nil {
			return fmt.Errorf("mounting %s: %w", dir, err)
		}
		mounted = append(mounted, p)
		return nil
	}
	if err := mount(r.device, "", "btrfs", 0, "subvol="+system); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(at, "etc/fstab"))
	if err != nil {
		return err
	}
	if err := store.Write(filepath.Join(at, "etc/fstab"), []byte(moveRoot(string(b), system)), 0o644); err != nil {
		return err
	}
	const quiet = unix.MS_NOSUID | unix.MS_NOEXEC | unix.MS_NODEV
	err = errors.Join(
		mount("proc", "proc", "proc", quiet, ""),
		mount("sysfs", "sys", "sysfs", quiet|unix.MS_RDONLY, ""),
		mount("tmpfs", "dev", "tmpfs", unix.MS_NOSUID, "mode=755"),
		mount("devpts", "dev/pts", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=620"),
		mount("tmpfs", "dev/shm", "tmpfs", quiet&^unix.MS_NOEXEC, "mode=1777"),
		mount("tmpfs", "run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=755"),
		mount("tmpfs", "tmp", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777"),
		// The packages of the boot loader want their directory.
		mount("tmpfs", configDir, "tmpfs", quiet, "mode=700"),
		mount(packagesDir(), "run/update", "", unix.MS_BIND, ""),
		mount(configDir, "run/configuration", "", unix.MS_BIND, ""),
		unix.Mount("", filepath.Join(at, "run/configuration"), "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""),
		os.MkdirAll(filepath.Join(at, grubDir), 0o700),
	)
	for _, s := range shared {
		err = errors.Join(err, mount(s.dir, s.dir, "", unix.MS_BIND, ""))
	}
	if err != nil {
		return err
	}
	for name, dev := range map[string][2]uint32{"null": {1, 3}, "zero": {1, 5}, "full": {1, 7}, "random": {1, 8}, "urandom": {1, 9}, "tty": {5, 0}} {
		p := filepath.Join(at, "dev", name)
		if err := errors.Join(unix.Mknod(p, unix.S_IFCHR|0o666, int(unix.Mkdev(dev[0], dev[1]))), os.Chmod(p, 0o666)); err != nil {
			return err
		}
	}
	for to, l := range map[string]string{"ptmx": "pts/ptmx", "fd": "/proc/self/fd", "stdin": "fd/0", "stdout": "fd/1", "stderr": "fd/2"} {
		if err := os.Symlink(l, filepath.Join(at, "dev", to)); err != nil {
			return err
		}
	}
	// Tells maintainer scripts not to start anything.
	policy := filepath.Join(at, "usr/sbin/policy-rc.d")
	if err := errors.Join(os.WriteFile(policy, []byte("#!/bin/sh\nexit 101\n"), 0o755), os.WriteFile(filepath.Join(at, "run/update.list"), []byte(sources), 0o644), os.MkdirAll(filepath.Join(at, "run/lists/partial"), 0o755)); err != nil {
		return err
	}
	defer os.Remove(policy)
	in := inside{at, progress}
	apt := func(args ...string) error {
		return in.run(append([]string{"apt-get", "-q", "-y",
			"-o", "Dir::Etc::sourcelist=/run/update.list", "-o", "Dir::Etc::sourceparts=-", "-o", "Dir::State::lists=/run/lists",
			"-o", "APT::Sandbox::User=root", "-o", "APT::Install-Recommends=false", "-o", "APT::Status-Fd=3",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-unsafe-io"}, args...)...)
	}
	if err := apt("update"); err != nil {
		return err
	}
	if err := apt(append([]string{"install"}, m.Install...)...); err != nil {
		return err
	}
	if err := apt("dist-upgrade"); err != nil {
		return err
	}
	if err := apt("autoremove", "--purge"); err != nil {
		return err
	}
	// From here on, the new version knows best.
	if err := in.run(Command, "finish"); err != nil {
		return err
	}
	if err := in.run("/usr/sbin/ngfwd", "-check", "-state", "/run/configuration"); err != nil {
		return fmt.Errorf("the new version cannot use the configuration of this firewall: %w", err)
	}
	return nil
}

type inside struct {
	dir      string
	progress func(int)
}

// run runs a program in the new system. What it writes goes to the log.
func (n inside) run(args ...string) error {
	fmt.Println("+", strings.Join(args, " "))
	status, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer status.Close()
	c := exec.Command("chroot", append([]string{n.dir}, args...)...)
	c.Dir = "/"
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8", "HOME=/root", "DEBIAN_FRONTEND=noninteractive", "SYSTEMD_OFFLINE=1"}
	var end tail
	c.Stdout, c.Stderr = io.MultiWriter(os.Stdout, &end), io.MultiWriter(os.Stdout, &end)
	c.ExtraFiles = []*os.File{w}
	if err := c.Start(); err != nil {
		_ = w.Close()
		return err
	}
	_ = w.Close()
	sc := bufio.NewScanner(status)
	for sc.Scan() {
		// Such as pmstatus:ngfw:45.5:Installing ngfw
		if f := strings.SplitN(sc.Text(), ":", 4); len(f) == 4 && f[0] == "pmstatus" {
			if p, err := strconv.ParseFloat(f[2], 64); err == nil {
				n.progress(int(p))
			}
		}
	}
	if err := c.Wait(); err != nil {
		return fmt.Errorf("%s: %w: %s", filepath.Base(args[0]), err, end.last())
	}
	return nil
}

// tail keeps the end of what a program writes.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if n := len(t.b) - 2000; n > 0 {
		t.b = t.b[n:]
	}
	return len(p), nil
}

// last returns the last lines that look like errors, or the last line.
func (t *tail) last() string {
	lines := strings.Split(strings.TrimSpace(string(t.b)), "\n")
	var bad []string
	for _, l := range lines {
		if strings.HasPrefix(l, "E:") || strings.HasPrefix(l, "dpkg: error") {
			bad = append(bad, l)
		}
	}
	if len(bad) == 0 {
		return lines[len(lines)-1]
	}
	return strings.Join(bad, " ")
}

// Finish completes a new system from the inside. It is the first program of the
// new version that runs.
func Finish() error {
	// Debian enables the services of new packages. Ours run under names of
	// their own.
	if out, err := exec.Command("/usr/lib/ngfw/take-over", "--services").CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return Entry()
}
