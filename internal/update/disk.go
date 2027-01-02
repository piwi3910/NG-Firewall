package update

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
	"github.com/azrtydxb/Kuvryn-Guard/internal/watchdog"
)

// The disk has two partitions for the system, A and B. One of them runs, and an
// update goes into the other. What both use together is on two more partitions:
// the configuration with the boot loader, and data in Btrfs subvolumes.

// volume is a directory on the data partition.
type volume struct {
	subvolume, dir string
	mode           os.FileMode // when the directory does not exist yet
	options        string
}

// shared are directories that both systems use. Going back to the earlier
// system must not take away logs or data of the user.
var shared = []volume{
	{"@log", "/var/log", 0o755, "nosuid,nodev,noexec"},
	{"@volumes", "/var/lib/kvguard-volumes", 0o700, "nosuid,nodev"},
	{"@bastion", "/var/lib/kvguard-bastion", 0o700, "nosuid,nodev,noexec"},
	{"@updates", Dir, 0o700, "nosuid,nodev,noexec"},
}

// own are directories that each system has for itself, because another version
// may not understand them. They change all the time, so an update starts with a
// snapshot instead of copying files that are in use. The name of the system is
// added to that of the subvolume.
var own = []volume{
	{"@platform-", "/var/lib/kvguard-platform", 0o700, "nodev"},
	{"@dns-", "/var/lib/kvguard-dns", 0o755, "nosuid,nodev,noexec"},
	{"@ai-", "/var/lib/kvguard-ai", 0o755, "nosuid,nodev,noexec"},
}

// volumesOf returns everything that a system mounts from the data partition.
func volumesOf(system string) []volume {
	return append(slices.Clone(shared), ownOf(system)...)
}

func ownOf(system string) []volume {
	all := slices.Clone(own)
	for i := range all {
		all[i].subvolume += system
	}
	return all
}

// line is the one for fstab.
func (v volume) line(l layout) string {
	return fmt.Sprintf("UUID=%s %s btrfs subvol=%s,%s 0 0\n", l.Data.FS, v.dir, v.subvolume, v.options)
}

// The names of the systems, which are also those of their partitions.
const (
	slotA = "a"
	slotB = "b"
)

func other(system string) string {
	if system == slotA {
		return slotB
	}
	return slotA
}

// partition is found by its number in the partition table, which stays when its
// file system is made again. A system in the image of a disk, before the first
// start, does not know that number yet.
type partition struct {
	Part string `json:"partition"`  // PARTUUID
	FS   string `json:"fileSystem"` // UUID, the same after every update
	// Array is the UUID of the array that takes the place of a partition when
	// drives are mirrored.
	Array string `json:"array,omitempty"`
}

func (p partition) device() (string, error) {
	if p.Array != "" {
		return arrayDevice(p.Array)
	}
	return run("findfs", "PARTUUID="+p.Part)
}

// layout is where everything is. It is next to the files of the boot loader.
type layout struct {
	Systems map[string]partition `json:"systems"`
	Data    partition            `json:"data"`
	Mirror  *mirror              `json:"mirror,omitempty"`
	// Next is the file system with the boot loader files of the mirrored system,
	// while that is on trial.
	Next string `json:"next,omitempty"`
}

func layoutFile() string { return filepath.Join(filepath.Dir(grubDir), "disk.json") }

func (l layout) save() error { return store.WriteJSON(layoutFile(), l) }

func readLayout() (layout, error) {
	var l layout
	return l, store.ReadJSON(layoutFile(), &l)
}

// root is the running system.
type root struct {
	layout
	system string // a or b
	device string // such as /dev/sda3
}

func run(name string, args ...string) (string, error) { return feed("", name, args...) }

// feed runs a program that reads input.
func feed(input, name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	c.Stdin = strings.NewReader(input)
	var out, bad bytes.Buffer
	c.Stdout, c.Stderr = &out, &bad
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(bad.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// probe reads what a partition is from the partition itself. The database of
// udev does not know yet what changed a moment ago.
func probe(device string) (partition, error) {
	part, err := run("blkid", "-p", "-s", "PART_ENTRY_UUID", "-o", "value", device)
	if err != nil {
		return partition{}, err
	}
	fs, err := run("blkid", "-p", "-s", "UUID", "-o", "value", device)
	if err == nil && fs == "" {
		err = fmt.Errorf("%s has no file system", device)
	}
	return partition{Part: part, FS: fs}, err
}

func deviceOf(dir string) (string, error) {
	out, err := run("findmnt", "-nrvfo", "SOURCE", "--mountpoint", dir)
	if err != nil {
		return "", fmt.Errorf("%s is not a partition of its own", dir)
	}
	return out, nil
}

var errLayout = errors.New("the disk has no partitions A and B for the system")

func findRoot() (root, error) {
	var l layout
	if err := store.ReadJSON(layoutFile(), &l); err != nil {
		return root{}, errLayout
	}
	device, err := deviceOf("/")
	if err != nil {
		return root{}, err
	}
	fs, err := run("blkid", "-p", "-s", "UUID", "-o", "value", device)
	if err != nil {
		return root{}, err
	}
	for name, x := range l.Systems {
		if x.FS == fs {
			return root{l, name, device}, nil
		}
	}
	return root{}, errLayout
}

// mountTemporarily mounts a file system where nobody else looks.
func mountTemporarily(device, kind string, readOnly bool) (dir string, unmount func() error, err error) {
	if dir, err = os.MkdirTemp("/run", "kvguard-disk."); err != nil {
		return "", nil, err
	}
	options := "rw"
	if readOnly {
		options = "ro"
	}
	if _, err := run("mount", "-t", kind, "-o", options, device, dir); err != nil {
		return "", nil, errors.Join(err, os.Remove(dir))
	}
	return dir, func() error {
		if err := unix.Unmount(dir, 0); err != nil {
			return fmt.Errorf("unmounting %s: %w", dir, err)
		}
		return os.Remove(dir)
	}, nil
}

// mountData makes all subvolumes visible in a directory.
func (l layout) mountData() (dir string, unmount func() error, err error) {
	device, err := l.Data.device()
	if err != nil {
		return "", nil, err
	}
	return mountTemporarily(device, "btrfs", false)
}

// makeCopy fills the partition of a system with a copy of the running one.
func (r root) makeCopy(system string, progress func(int)) (err error) {
	target := r.Systems[system]
	device, err := target.device()
	if err != nil {
		return err
	}
	if device == r.device {
		return errors.New("the running system cannot replace itself")
	}
	// Another view of the running system, without what is mounted in it.
	from, unmount, err := bindTemporarily("/")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unmount()) }()
	return fill(device, "ngfw-"+system, target.FS, from, progress, nil)
}

// fill formats a device and copies files to it. Then change can change them.
// progress and change can be nil.
func fill(device, label, fs, from string, progress func(int), change func(dir string) error) (err error) {
	if _, err := run("mkfs.ext4", "-q", "-F", "-L", label, "-U", fs, device); err != nil {
		return err
	}
	to, unmount, err := mountTemporarily(device, "ext4", false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unmount()) }()
	stop := func() {}
	if progress != nil {
		stop = watchFill(from, to, progress)
	}
	err = copyTree(from, to)
	stop()
	if err != nil {
		return err
	}
	if err := watchdog.Rest(to); err != nil {
		return err
	}
	if change == nil {
		return nil
	}
	return change(to)
}

// watchFill tells how full the file system at to is, compared with that at from,
// until the function that it returns is called.
func watchFill(from, to string, progress func(int)) (stop func()) {
	all, err := usedSpace(from)
	if err != nil || all == 0 {
		return func() {}
	}
	end, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-end:
				return
			case <-t.C:
				if done, err := usedSpace(to); err == nil {
					progress(int(min(done*100/all, 100)))
				}
			}
		}
	}()
	return func() { close(end); <-ended }
}

func usedSpace(dir string) (int64, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return int64(s.Blocks-s.Bfree) * s.Bsize, nil
}

// unlike says what differs in directories that do not change while the system
// runs. Files that changed while they were copied are no fault, but there are none
// in these.
func unlike(from, to string, dirs ...string) error {
	for _, d := range dirs {
		if out, err := exec.Command("diff", "-rq", "--no-dereference", filepath.Join(from, d), filepath.Join(to, d)).CombinedOutput(); err != nil {
			first, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
			return fmt.Errorf("the copy is not like the running system: %w: %s", err, first)
		}
	}
	return nil
}

func bindTemporarily(source string) (dir string, unmount func() error, err error) {
	if dir, err = os.MkdirTemp("/run", "kvguard-disk."); err != nil {
		return "", nil, err
	}
	if err := unix.Mount(source, dir, "", unix.MS_BIND, ""); err != nil {
		return "", nil, errors.Join(err, os.Remove(dir))
	}
	return dir, func() error {
		if err := unix.Unmount(dir, 0); err != nil {
			return fmt.Errorf("unmounting %s: %w", dir, err)
		}
		return os.Remove(dir)
	}, nil
}

// copyTree copies files that may change meanwhile. That is all right for the
// few that do, such as a lease: each file is replaced as a whole or can be made
// again.
func copyTree(from, to string) error {
	keep := []string{"--numeric-owner", "--acls", "--xattrs", "--xattrs-include=*"}
	read := exec.Command("tar", append(keep, "--one-file-system", "--sparse", "--warning=no-file-ignored", "-C", from, "-cf", "-", ".")...)
	write := exec.Command("tar", append(keep, "--same-permissions", "--same-owner", "-C", to, "-xf", "-")...)
	var badRead, badWrite tail
	read.Stderr, write.Stderr = &badRead, &badWrite
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	read.Stdout, write.Stdin = w, r
	errWrite, errRead := write.Start(), read.Start()
	_, _ = r.Close(), w.Close()
	if errRead == nil {
		errRead = read.Wait()
	}
	if errWrite == nil {
		errWrite = write.Wait()
	}
	// 1 means that a file changed or went away while it was read.
	var exit *exec.ExitError
	if errors.As(errRead, &exit) && exit.ExitCode() == 1 {
		errRead = nil
	}
	if errWrite != nil {
		return fmt.Errorf("copying the system: %w: %s", errWrite, badWrite.last())
	}
	if errRead != nil {
		return fmt.Errorf("reading the system: %w: %s", errRead, badRead.last())
	}
	return nil
}

// copyOwn gives another system a snapshot of the directories in own.
func (r root) copyOwn(disk, system string) error {
	for _, v := range own {
		from, to := filepath.Join(disk, v.subvolume+r.system), filepath.Join(disk, v.subvolume+system)
		if err := deleteSubvolume(to); err != nil {
			return err
		}
		if _, err := os.Stat(from); errors.Is(err, os.ErrNotExist) {
			continue // see AddVolumes. The directory came along with the system
		}
		if _, err := run("btrfs", "subvolume", "snapshot", from, to); err != nil {
			return err
		}
	}
	return nil
}

func deleteSubvolume(path string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_, err := run("btrfs", "subvolume", "delete", "--commit-after", path)
	return err
}

func versionOf(dir string) (string, error) { return packageVersion(dir, ours) }

func packageVersion(dir, name string) (string, error) {
	return run("dpkg-query", "--admindir="+filepath.Join(dir, "var/lib/dpkg"), "-W", "-f", "${Version}", name)
}

func freeSpace(dir string) (int64, error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, err
	}
	return int64(s.Bavail) * s.Bsize, nil
}

// kept is what stays in configDir when the configuration is replaced. The
// conversations with the assistant are in no copy, so that deleting one is enough.
var kept = map[string]bool{"boot": true, "lost+found": true, "assistant": true}

// saveConfig keeps a copy of the configuration for a system, as it was when that
// system stopped using it.
func saveConfig(system string) error { return saveFrom(configDir, savedDir(system)) }

func saveFrom(dir, to string) error {
	part := to + ".part"
	if err := errors.Join(os.RemoveAll(part), os.MkdirAll(part, 0o700)); err != nil {
		return err
	}
	if err := copyConfig(dir, part); err != nil {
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
	back, err := restoreFrom(savedDir(system), configDir)
	if !back || err != nil {
		return false, err
	}
	return true, settle(configDir)
}

func restoreFrom(from, dir string) (bool, error) {
	if _, err := os.Stat(from); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, e := range es {
		if !kept[e.Name()] {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return false, err
			}
		}
	}
	if err := copyConfig(from, dir); err != nil {
		return false, err
	}
	return true, nil
}

// understands says whether the version at root can use the configuration in dir.
func understands(root, dir string) error {
	program := filepath.Join(root, "usr/sbin/kvguardd")
	if _, err := os.Stat(program); errors.Is(err, os.ErrNotExist) {
		program = filepath.Join(root, "usr/sbin/ngfwd") // a version from before the product had its name
	}
	out, err := exec.Command(program, "-check", "-state", dir).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// saveForOther keeps the configuration of now for the other system, which stays
// behind while the running one is updated. The new version may soon write
// something that the other one cannot read, and it then goes on with this copy.
func (r root) saveForOther() error {
	name := other(r.system)
	p, ok := r.Systems[name]
	if !ok {
		return nil
	}
	device, err := p.device()
	if err != nil {
		return err
	}
	at, unmount, err := mountTemporarily(device, "ext4", true)
	if err != nil {
		return err
	}
	return errors.Join(saveReadable(at, configDir, savedDir(name)), unmount())
}

// saveReadable replaces the copy in to, unless the version at root cannot read
// what is in dir. The older copy is then the last one that it can use.
func saveReadable(root, dir, to string) error {
	if err := understands(root, dir); err != nil {
		slog.Info("the other system cannot read the configuration, so its older copy stays", "reason", err)
		return nil
	}
	return saveFrom(dir, to)
}
