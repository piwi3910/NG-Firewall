package update

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// room is what must stay free on the data partition besides the packages.
const room = 512 << 20

func installing(percent int) { _ = Job{Step: StepInstall, Percent: percent}.save() }

// InstallAndStart installs the update in Dir. One that changes nothing the machine
// needs to start goes into the running system, and traffic goes on. Otherwise,
// and if all of it is asked for, it goes into the other system, and start
// restarts into that.
func InstallAndStart(ctx context.Context, start, all bool) error {
	installing(0)
	r, s, err := ready()
	if err != nil {
		return err
	}
	if r.Mirror != nil && r.Mirror.First != nil {
		return errors.New("the drives are still being mirrored. Try again later")
	}
	m, err := unpack(UpdateFile, func(done, size int64) { installing(int(done * 20 / max(size, 1))) })
	if err != nil {
		return err
	}
	defer os.RemoveAll(packagesDir())
	now, err := versionOf("/")
	if err != nil {
		return err
	}
	if !newer(m.Version, now) && (!all || m.Version != now) {
		return fmt.Errorf("version %s is not newer than the running version %s", m.Version, now)
	}
	why := ""
	if !all {
		p, err := planLive(m)
		if err != nil {
			return err
		}
		if p.restart == "" {
			return r.live(ctx, s, m, p)
		}
		why = p.restart
		fmt.Println("this update needs a restart:", why)
	}
	name, err := r.installBeside(s, m, why)
	if err != nil || !start {
		return err
	}
	return Start(name)
}

// installBeside copies the running system to the other partition and brings the
// copy to the version of the update. The running system stays as it is.
func (r root) installBeside(s State, m Manifest, why string) (name string, err error) {
	name = other(r.system)
	debian, err := r.prepareBeside(&s, name)
	if err != nil {
		return "", err
	}
	installing(30)
	version, err := r.installIn(name, m, func(p int) { installing(30 + p*65/100) })
	if err != nil {
		return "", errors.Join(err, forget(r, &s))
	}
	if version != m.Version {
		return "", fmt.Errorf("the update has version %s inside instead of %s", version, m.Version)
	}
	unix.Sync()
	s.Systems = append(slices.DeleteFunc(s.Systems, func(x System) bool { return x.Name == name }), System{Name: name, Version: version, Installed: time.Now(), Reason: why, Debian: debian})
	s.Patches = 0
	return name, errors.Join(s.save(), writeMenu(r, s.Systems))
}

// prepareBeside makes the other system a copy of the running one. If it already
// waits for a restart it stays, so what was installed there comes along. The
// result lists the newer parts of Debian that it has.
func (r root) prepareBeside(s *State, name string) (debian []Package, err error) {
	if x := s.ready(r.system); x != nil {
		return x.Debian, nil
	}
	return nil, r.copySystem(s, name, nil)
}

// copySystem fills the other partition with a copy of the running system, which
// cannot start before adapt.
func (r root) copySystem(s *State, name string, progress func(int)) (err error) {
	if _, ok := r.Systems[name]; !ok {
		return errors.New("the disk is too small for a second system. Updates need a disk of 16 GB")
	}
	disk, unmount, err := r.mountData()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unmount()) }()
	// Only the running system is worth keeping: it becomes the one to go
	// back to.
	if err := forget(r, s); err != nil {
		return err
	}
	if err := r.makeCopy(name, progress); err != nil {
		return err
	}
	return r.copyOwn(disk, name)
}

func unpack(file string, progress func(done, all int64)) (Manifest, error) {
	var m Manifest
	keys, err := Keys(KeyDir)
	if err != nil {
		return m, err
	}
	f, err := os.Open(filepath.Join(Dir, file))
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
	free, err := freeSpace(Dir)
	if err != nil {
		return m, err
	}
	if need := m.Size() + room; free < need {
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

// forget leaves only the running system. The partition of the other one can be
// used again from then on, so it must not be in the boot menu.
func forget(r root, s *State) error {
	s.Systems = slices.DeleteFunc(s.Systems, func(x System) bool { return x.Name != r.system })
	return errors.Join(writeMenu(r, s.Systems), s.save(), os.RemoveAll(savedDir(other(r.system))))
}

// within mounts a copy of the running system and makes it one of its own, whose
// programs can run there while f works on it. They see no disks, and neither the network nor the
// services of the running system.
func (r root) within(system string, f func(at string) error) (err error) {
	device, err := r.Systems[system].device()
	if err != nil {
		return err
	}
	at, err := os.MkdirTemp("/run", "kvguard-new.")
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
	if err := mount(device, "", "ext4", 0, ""); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(at, "etc/fstab"))
	if err != nil {
		return err
	}
	if err := store.Write(filepath.Join(at, "etc/fstab"), []byte(moveRoot(string(b), r.system, system, r.layout)), 0o644); err != nil {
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
	return f(at)
}

// aptOptions makes the package manager see only the packages of the update. dir
// has the list update.list and the directory lists.
func aptOptions(dir string) []string {
	return []string{
		"-o", "Dir::Etc::sourcelist=" + dir + "/update.list", "-o", "Dir::Etc::sourceparts=-", "-o", "Dir::State::lists=" + dir + "/lists",
		"-o", "APT::Sandbox::User=root", "-o", "APT::Install-Recommends=false", "-o", "APT::Status-Fd=3",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
	}
}

func prepareApt(dir, packages string) error {
	return errors.Join(os.MkdirAll(filepath.Join(dir, "lists/partial"), 0o755),
		os.WriteFile(filepath.Join(dir, "update.list"), []byte("deb [trusted=yes] file:"+packages+" ./\n"), 0o644))
}

// installIn runs the package manager in the new system. It returns the version
// that is installed then.
func (r root) installIn(system string, m Manifest, progress func(int)) (version string, err error) {
	err = r.within(system, func(at string) error {
		version, err = installAt(at, m, progress)
		return err
	})
	return version, err
}

func installAt(at string, m Manifest, progress func(int)) (string, error) {
	// Tells maintainer scripts not to start anything.
	policy := filepath.Join(at, "usr/sbin/policy-rc.d")
	if err := errors.Join(os.WriteFile(policy, []byte("#!/bin/sh\nexit 101\n"), 0o755), prepareApt(filepath.Join(at, "run"), "/run/update")); err != nil {
		return "", err
	}
	defer os.Remove(policy)
	in := inside{[]string{"chroot", at}, []string{"SYSTEMD_OFFLINE=1"}, progress}
	apt := func(args ...string) error {
		return in.run(append(append([]string{"apt-get", "-q", "-y"}, aptOptions("/run")...), append([]string{"-o", "Dpkg::Options::=--force-unsafe-io"}, args...)...)...)
	}
	if err := apt("update"); err != nil {
		return "", err
	}
	if err := apt(append([]string{"install"}, m.Install...)...); err != nil {
		return "", err
	}
	if err := apt("dist-upgrade"); err != nil {
		return "", err
	}
	return completeAt(at, in, apt)
}

// completeAt does what follows after packages of a new system changed. It returns
// the version of the firewall in it.
func completeAt(at string, in inside, apt func(...string) error) (string, error) {
	if err := apt("autoremove", "--purge"); err != nil {
		return "", err
	}
	// From here on, the new version knows best.
	if err := in.run(Command, "finish"); err != nil {
		return "", err
	}
	if err := in.run("/usr/sbin/kvguardd", "-check", "-state", "/run/configuration"); err != nil {
		return "", fmt.Errorf("the new version cannot use the configuration of this firewall: %w", err)
	}
	return versionOf(at)
}

// inside is where a program of the update runs.
type inside struct {
	prefix   []string // the program that brings it there, with its arguments
	env      []string
	progress func(int)
}

// run runs a program there. What it writes goes to the log.
func (n inside) run(args ...string) error {
	fmt.Println("+", strings.Join(args, " "))
	status, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer status.Close()
	c := exec.Command(n.prefix[0], append(slices.Clone(n.prefix[1:]), args...)...)
	c.Dir = "/"
	c.Env = append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8", "HOME=/root", "DEBIAN_FRONTEND=noninteractive"}, n.env...)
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
		// Such as pmstatus:kvguard:45.5:Installing kvguard, or dlstatus while downloading.
		if f := strings.SplitN(sc.Text(), ":", 4); len(f) == 4 && (f[0] == "pmstatus" || f[0] == "dlstatus") {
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
	if err := adopt("/"); err != nil {
		return fmt.Errorf("moving to the names of now: %w", err)
	}
	// Debian enables the services of new packages. Ours run under names of
	// their own.
	if out, err := exec.Command("/usr/lib/kvguard/take-over", "--services").CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	// Also takes away what a new or changed package brought back.
	c := exec.Command("/usr/lib/kvguard/harden")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("hardening: %w", err)
	}
	if os.Getenv("KVGUARD_LIVE") == "1" {
		// The control service of the version before still runs, so the
		// configuration is as that one wrote it. This runs here and not before the
		// installation, so that it also helps with the update that brings it.
		if r, err := findRoot(); err != nil {
			slog.Error("no configuration is kept for the other system", "error", err)
		} else if err := r.saveForOther(); err != nil {
			slog.Error("keeping the configuration for the other system", "error", err)
		}
	}
	return Entry()
}
