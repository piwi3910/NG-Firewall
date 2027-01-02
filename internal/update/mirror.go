package update

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Everything can be on several drives. Each has the same partitions. Those with
// the systems, the configuration and the data are arrays of Linux (md, RAID 1).
// The one that the firmware reads cannot be, so each drive has its own.
//
// A firewall on one drive gets a mirror in these steps, and only the restart
// interrupts traffic:
//
//  1. Mirror prepares the new drive as a mirror with one half missing, and copies
//     the systems and the configuration to it. The first drive stays as it is.
//  2. The firewall restarts into the copy, on trial like a new version. If that
//     does not work, it goes on with the first drive.
//  3. FinishMirror moves the data, erases the first drive and adds it. It goes on
//     where it was when the power fails in between.

// mirrorEntry is the copy on the mirror in the boot menu of the first drive.
const mirrorEntry = "mirror"

// arrays are what is mirrored, in the order of the partitions, which begin after
// the one for the firmware and the one for GRUB on machines with BIOS.
var arrays = []string{slotA, slotB, "config", "data"}

const (
	firstArray = 3
	espMiB     = 512
	// overhead is what an array needs on each drive besides its content.
	overheadMiB = 132
	// spareMiB stays free, because drives of the same size are never quite so.
	spareMiB = 64
	minData  = 2000
)

// member is a drive that belongs to the mirror.
type member struct {
	Part string `json:"partition"`  // PARTUUID of the partition for the firmware
	FS   string `json:"fileSystem"` // and its file system
}

type mirror struct {
	Arrays map[string]string `json:"arrays"` // UUIDs
	Sizes  map[string]int64  `json:"sizes"`  // in MiB
	Drives []member          `json:"drives"`
	// First is the drive that the firewall was on, until it is part of the
	// mirror.
	First *firstDrive `json:"first,omitempty"`
}

type firstDrive struct {
	Config partition `json:"config"` // with the boot loader that still starts
	Data   partition `json:"data"`
}

func (m *mirror) envs() []string {
	var out []string
	for _, d := range m.Drives {
		out = append(out, d.FS)
	}
	return out
}

func arrayDevice(id string) (string, error) {
	if d, err := filepath.EvalSymlinks("/dev/disk/by-id/md-uuid-" + id); err == nil {
		return d, nil
	}
	// The installer has no such names.
	all, _ := filepath.Glob("/sys/block/md*")
	for _, a := range all {
		device := "/dev/" + filepath.Base(a)
		if out, err := run("mdadm", "--detail", "--export", device); err == nil && arrayID(out) == id {
			return device, nil
		}
	}
	return "", errors.New("a part of the mirror is not running")
}

func arrayID(export string) string {
	for line := range strings.Lines(export) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "MD_UUID="); ok {
			return v
		}
	}
	return ""
}

// onESP runs f with the partition for the firmware mounted.
func (d member) onESP(f func(dir string) error) (err error) {
	device, err := partition{Part: d.Part}.device()
	if err != nil {
		return err
	}
	dir, unmount, err := mountTemporarily(device, "vfat", false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unmount()) }()
	return f(dir)
}

func (m *mirror) readEnv() (grubEnv, error) {
	var all []grubEnv
	var bad error
	for _, d := range m.Drives {
		err := d.onESP(func(dir string) error {
			b, err := os.ReadFile(filepath.Join(dir, "ngfw/grubenv"))
			if err == nil {
				all = append(all, parseEnv(b))
			}
			return err
		})
		bad = errors.Join(bad, err)
	}
	if len(all) == 0 {
		return grubEnv{}, fmt.Errorf("no drive has the notes of the boot loader: %w", bad)
	}
	return newestEnv(all), nil
}

func (e grubEnv) number() int {
	n, _ := strconv.Atoi(e[envNumber])
	return n
}

// newestEnv does the same as the boot loader.
func newestEnv(all []grubEnv) grubEnv {
	best := slices.MaxFunc(all, func(a, b grubEnv) int { return cmp.Compare(a.number(), b.number()) })
	for _, e := range all {
		if e.number() == best.number() && e[envTried] == "1" {
			return e
		}
	}
	return best
}

// saveEnv is successful when one drive has it, as others may be broken.
func (m *mirror) saveEnv(e grubEnv) error {
	n := 0
	if old, err := m.readEnv(); err == nil {
		n = old.number()
	}
	e[envNumber] = strconv.Itoa(n + 1)
	b, err := e.bytes()
	if err != nil {
		return err
	}
	var bad error
	saved := false
	for _, d := range m.Drives {
		err := d.onESP(func(dir string) error { return writeEnv(dir, b) })
		if err != nil {
			slog.Error("a drive does not get the notes for the boot loader", "error", err)
		}
		saved, bad = saved || err == nil, errors.Join(bad, err)
	}
	if saved {
		return nil
	}
	return bad
}

// writeEnv writes over the file in its place. It fits in one sector.
func writeEnv(esp string, b []byte) error {
	if err := os.MkdirAll(filepath.Join(esp, "ngfw"), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(esp, "ngfw/grubenv"), os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(b, 0)
	return errors.Join(err, f.Sync(), f.Close())
}

// partOf returns the name of a partition, such as /dev/sda3 or /dev/nvme0n1p3.
func partOf(disk string, n int) string {
	if c := disk[len(disk)-1]; c >= '0' && c <= '9' {
		disk += "p"
	}
	return disk + strconv.Itoa(n)
}

func diskOf(device string) (string, error) {
	out, err := run("lsblk", "-dnro", "PKNAME", device)
	if err != nil || out == "" {
		return "", fmt.Errorf("%s is not a partition of a drive", device)
	}
	return "/dev/" + strings.Fields(out)[0], nil
}

func mib(device string) (int64, error) {
	out, err := run("blockdev", "--getsize64", device)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(out, 10, 64)
	return n >> 20, err
}

// needs is how large a drive must be for arrays of these sizes.
func needs(sizes map[string]int64) int64 {
	n := int64(espMiB + 1 + 2) // and the partition table at both ends
	for _, a := range arrays {
		n += sizes[a] + overheadMiB
	}
	return n
}

func partitionTable(sizes map[string]int64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "label: gpt\nsize=%dMiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B\nsize=1MiB, type=21686148-6449-6E6F-744E-656564454649\n", espMiB)
	for _, a := range arrays {
		fmt.Fprintf(&b, "size=%dMiB, type=A19D880F-05FC-4D3B-A006-743F0F84911E, name=ngfw-%s\n", sizes[a]+overheadMiB, a)
	}
	return b.String()
}

// prepare erases a drive and gives it the partitions of the mirror.
func prepare(disk string, sizes map[string]int64) (member, error) {
	if err := release(disk); err != nil {
		return member{}, err
	}
	if _, err := feed(partitionTable(sizes), "sfdisk", "-q", "--wipe", "always", "--wipe-partitions", "always", disk); err != nil {
		return member{}, err
	}
	_, _ = run("udevadm", "settle") // the installer has none in here
	for i := range arrays {
		// An array from an earlier life can be in the same place.
		_, _ = run("mdadm", "--zero-superblock", partOf(disk, firstArray+i))
	}
	esp := partOf(disk, 1)
	if _, err := run("mkfs.vfat", "-F", "32", "-n", "NGFW-BOOT", esp); err != nil {
		return member{}, err
	}
	p, err := probe(esp)
	return member{p.Part, p.FS}, err
}

// release stops arrays from an earlier life of a drive.
func release(disk string) error {
	l, err := readLayout()
	if err != nil {
		return err
	}
	ours := map[string]bool{}
	if l.Mirror != nil {
		for _, id := range l.Mirror.Arrays {
			if d, err := arrayDevice(id); err == nil {
				ours[d] = true
			}
		}
	}
	base := filepath.Base(disk)
	users, _ := filepath.Glob("/sys/class/block/" + base + "/holders/*")
	more, _ := filepath.Glob("/sys/class/block/" + base + "/" + base + "*/holders/*")
	for _, u := range append(users, more...) {
		device := "/dev/" + filepath.Base(u)
		if ours[device] {
			return fmt.Errorf("the drive %s is in use by the mirror", disk)
		}
		if !strings.HasPrefix(device, "/dev/md") {
			return fmt.Errorf("the drive %s is in use", disk)
		}
		if _, err := run("mdadm", "--stop", device); err != nil {
			return err
		}
	}
	if used, err := run("lsblk", "-nro", "MOUNTPOINTS", disk); err != nil || strings.TrimSpace(used) != "" {
		return errors.Join(fmt.Errorf("the drive %s is in use", disk), err)
	}
	return nil
}

func isEFI() bool {
	_, err := os.Stat("/sys/firmware/efi")
	return err == nil
}

// ready says whether the drives may be changed now.
func ready() (root, State, error) {
	r, err := findRoot()
	if err != nil {
		return r, State{}, err
	}
	s, err := readState()
	if err != nil {
		return r, s, err
	}
	env, err := readEnv()
	if err != nil {
		return r, s, err
	}
	if s.Trial != nil || s.Live != nil || env[envGood] != r.system {
		return r, s, errors.New("the running version has not proven itself yet. Try again in a few minutes")
	}
	return r, s, nil
}

// Mirror adds a drive, which it erases. If there was only one, the firewall
// restarts. The installer has nothing running yet, so its next start is that one.
func Mirror(disk string, installing bool) error {
	r, s, err := ready()
	if err != nil {
		return err
	}
	if r.Mirror != nil {
		if r.Mirror.First != nil {
			return errors.New("the drives are still being mirrored")
		}
		return r.addDrive(disk, s)
	}
	sizes, err := r.mirrorSizes(disk)
	if err != nil {
		return err
	}
	progress := func(percent int) { _ = Job{Step: StepCopy, Percent: percent}.saveDrives() }
	progress(0)
	next, err := r.makeMirror(disk, sizes, progress)
	if err != nil {
		return err
	}
	if installing {
		return next.start(r, s, false)
	}
	restarting := Job{Step: StepRestart}.saveDrives
	return startOnTrial(r, s, Trial{System: r.system, From: r.system, Mirror: true, Without: next.without}, restarting, func() error {
		return errors.Join(next.start(r, s, true), grubEnv{envGood: r.system, envTrial: mirrorEntry}.save())
	})
}

// mirrorSizes says how large the arrays become on this drive and the first one.
func (r root) mirrorSizes(disk string) (map[string]int64, error) {
	if err := r.canMirror(); err != nil {
		return nil, err
	}
	first, err := diskOf(r.device)
	if err != nil {
		return nil, err
	}
	if first == disk {
		return nil, errors.New("the firewall runs on this drive")
	}
	config, err := deviceOf(configDir)
	if err != nil {
		return nil, err
	}
	sizes := map[string]int64{}
	for name, find := range map[string]func() (string, error){
		slotA: r.Systems[slotA].device, slotB: r.Systems[slotB].device, "config": func() (string, error) { return config, nil },
	} {
		device, err := find()
		if err != nil {
			return nil, err
		}
		if d, err := diskOf(device); err != nil || d != first {
			return nil, errors.New("the firewall must be on one drive")
		}
		if sizes[name], err = mib(device); err != nil {
			return nil, err
		}
	}
	a, err := mib(first)
	if err != nil {
		return nil, err
	}
	b, err := mib(disk)
	if err != nil {
		return nil, err
	}
	sizes["data"] = min(a, b) - spareMiB - needs(sizes)
	need := int64(minData)
	var now unix.Statfs_t
	// In the installer it is not in use yet.
	if err := unix.Statfs(Dir, &now); err == nil && now.Type == unix.BTRFS_SUPER_MAGIC {
		need = max(need, int64(now.Blocks-now.Bfree)*now.Bsize>>20*5/4+1024)
	}
	if sizes["data"] < need {
		return nil, fmt.Errorf("the drive %s is too small. It needs %d GB or more", disk, (needs(sizes)-sizes["data"]+need+spareMiB)*(1<<20)/1e9+1)
	}
	return sizes, nil
}

func (r root) canMirror() error {
	if _, err := os.Stat(filepath.Join(ConfirmedDir, "board")); err == nil {
		return errors.New("small ARM boards start from one drive only")
	}
	if len(r.Systems) != 2 {
		return errors.New("the drive of this firewall is too small for a mirror")
	}
	return nil
}

// makeMirror copies the systems to a new mirror that has one drive.
func (r root) makeMirror(disk string, sizes map[string]int64, progress func(int)) (*newMirror, error) {
	drive, err := prepare(disk, sizes)
	if err != nil {
		return nil, err
	}
	m := &mirror{Arrays: map[string]string{}, Sizes: sizes, Drives: []member{drive}}
	_, _ = run("modprobe", "raid1")
	for i, name := range arrays {
		part := partOf(disk, firstArray+i)
		if _, err := run("mdadm", "--create", "/dev/md/ngfw-"+name, "--run", "--level=1", "--raid-devices=2", "--metadata=1.2", "--bitmap=internal",
			"--homehost=any", "--name=ngfw-"+name, fmt.Sprintf("--size=%d", sizes[name]<<10), part, "missing"); err != nil {
			return nil, err
		}
		out, err := run("mdadm", "--examine", "--export", part)
		if err != nil {
			return nil, err
		}
		m.Arrays[name] = arrayID(out)
	}
	_, _ = run("udevadm", "settle")
	progress(10)
	n := &newMirror{root: root{layout: layout{Systems: map[string]partition{}, Data: r.Data, Mirror: m}, system: r.system}, config: uuid.NewString()}
	for _, name := range []string{slotA, slotB} {
		n.Systems[name] = partition{FS: uuid.NewString(), Array: m.Arrays[name]}
	}
	fs, err := deviceOf(configDir)
	if err != nil {
		return nil, err
	}
	old, err := probe(fs)
	if err != nil {
		return nil, err
	}
	n.oldConfig = old.FS
	m.First = &firstDrive{Config: old, Data: r.Data}

	copySystem := func(name, from string) error {
		device, err := n.Systems[name].device()
		if err != nil {
			return err
		}
		return fill(device, "ngfw-"+name, n.Systems[name].FS, from, nil, func(dir string) error { return n.adapt(dir, name, r.Systems[name].FS) })
	}
	from, unmount, err := bindTemporarily("/")
	if err != nil {
		return nil, err
	}
	if err := errors.Join(copySystem(r.system, from), unmount()); err != nil {
		return nil, err
	}
	progress(50)
	s, err := readState()
	if err != nil {
		return nil, err
	}
	second := other(r.system)
	if s.find(second) == nil {
		// Its partition gets a file system with the next update.
		return n, nil
	}
	device, err := r.Systems[second].device()
	if err != nil {
		return nil, err
	}
	from, unmount, err = mountTemporarily(device, "ext4", true)
	if err != nil {
		return nil, err
	}
	if _, e := os.Stat(filepath.Join(from, "sbin/mdadm")); e == nil {
		err = copySystem(second, from)
	} else {
		n.without = second // it cannot start from a mirror
	}
	return n, errors.Join(err, unmount())
}

// newMirror is a mirror on its way.
type newMirror struct {
	root
	config, oldConfig string // file systems
	without           string // a system that was not copied
}

// adapt makes a copied system start from the mirror.
func (n *newMirror) adapt(dir, system, oldRoot string) error {
	name := filepath.Join(dir, "etc/fstab")
	b, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if err := store.Write(name, []byte(mirroredFstab(string(b), map[string]string{oldRoot: n.Systems[system].FS, n.oldConfig: n.config})), 0o644); err != nil {
		return err
	}
	name = filepath.Join(dir, "boot/ngfw.cfg")
	if b, err = os.ReadFile(name); err != nil {
		return err
	}
	return store.Write(name, []byte(strings.ReplaceAll(string(b), oldRoot, n.Systems[system].FS)), 0o644)
}

const deviceBound = "x-systemd.device-bound=no"

// mirroredFstab changes file systems, and leaves out the partition for the
// firmware: a drive that is gone must not keep the others from starting. The data
// moves to another device while it is in use, which must not make systemd unmount
// it and stop everything that needs it.
func mirroredFstab(fstab string, to map[string]string) string {
	var b strings.Builder
	for line := range strings.Lines(fstab) {
		f := strings.Fields(line)
		if len(f) > 1 && f[1] == "/boot/efi" || strings.HasPrefix(line, "# /boot/efi was on") {
			continue
		}
		if len(f) > 1 {
			if id, ok := strings.CutPrefix(f[0], "UUID="); ok && to[id] != "" {
				line = strings.Replace(line, id, to[id], 1)
			}
			if len(f) > 3 && f[2] == "btrfs" && !strings.Contains(f[3], deviceBound) {
				line = strings.Replace(line, f[3], f[3]+","+deviceBound, 1)
			}
		}
		b.WriteString(line)
	}
	return b.String()
}

// start copies the configuration, which nobody can change any more, and makes
// the boot loader of the first drive hand over to the mirror.
func (n *newMirror) start(r root, s State, trial bool) error {
	device, err := arrayDevice(n.Mirror.Arrays["config"])
	if err != nil {
		return err
	}
	s.Systems = slices.DeleteFunc(slices.Clone(s.Systems), func(x System) bool { return x.Name == n.without })
	env := grubEnv{envGood: r.system}
	if trial {
		env[envTrial] = r.system
	}
	err = fill(device, "kvguard-config", n.config, configDir, nil, func(dir string) error {
		grub := filepath.Join(dir, "boot/grub")
		return errors.Join(store.WriteJSON(filepath.Join(dir, "boot/disk.json"), n.layout), writeMenuIn(grub, n.root, s.Systems))
	})
	if err != nil {
		return err
	}
	if err := n.Mirror.saveEnv(env); err != nil {
		return err
	}
	r.Next = n.config
	if err := errors.Join(r.save(), writeMenu(r, s.Systems)); err != nil {
		return err
	}
	if trial {
		return nil
	}
	return grubEnv{envGood: mirrorEntry}.save()
}

// moveOver makes the boot loader of the first drive always start the mirror.
// Until the drives are mirrored, the firmware may still use it.
func (f *firstDrive) moveOver() (err error) {
	device, err := f.Config.device()
	if err != nil {
		return err
	}
	dir, unmount, err := mountTemporarily(device, "ext4", false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unmount()) }()
	return grubEnv{envGood: mirrorEntry}.saveIn(filepath.Join(dir, "boot/grub"))
}

// disk finds the drive, or nothing if it is gone.
func (f *firstDrive) disk() string {
	device, err := f.Data.device()
	if err != nil {
		return ""
	}
	disk, _ := diskOf(device)
	return disk
}

// FinishMirror adds the first drive to the mirror. The boot loader must be on the
// new drive before the first one is erased.
func FinishMirror() error {
	r, s, err := ready()
	if err != nil {
		return err
	}
	if r.Mirror == nil || r.Mirror.First == nil {
		return nil
	}
	_ = Job{Step: StepData}.saveDrives()
	if err := r.moveData(); err != nil {
		return fmt.Errorf("moving the data: %w", err)
	}
	if err := r.Mirror.Drives[0].bootable(); err != nil {
		return fmt.Errorf("installing the boot loader: %w", err)
	}
	disk := r.Mirror.First.disk()
	r.Mirror.First = nil
	if disk == "" {
		slog.Error("the first drive is gone, so there is no mirror yet")
		return errors.Join(r.save(), writeMenu(r, s.Systems))
	}
	return r.addDrive(disk, s)
}

// moveData moves the data to the mirror while it is in use.
func (r *root) moveData() error {
	to, err := arrayDevice(r.Mirror.Arrays["data"])
	if err != nil {
		return err
	}
	dir, unmount, err := func() (string, func() error, error) {
		device, err := run("findfs", "UUID="+r.Data.FS)
		if err != nil {
			return "", nil, err
		}
		return mountTemporarily(device, "btrfs", false)
	}()
	if err != nil {
		return err
	}
	defer func() {
		if err := unmount(); err != nil {
			slog.Error("unmounting the data", "error", err)
		}
	}()
	devices, err := run("btrfs", "filesystem", "show", "--raw", dir)
	if err != nil {
		return err
	}
	if !usesDevice(devices, to) {
		if _, err := run("btrfs", "device", "add", "-f", "-K", to, dir); err != nil {
			return err
		}
	}
	if from, err := (partition{Part: r.Mirror.First.Data.Part}).device(); err == nil && usesDevice(devices, from) {
		if _, err := run("btrfs", "device", "remove", from, dir); err != nil {
			return err
		}
	}
	r.Data = partition{FS: r.Data.FS, Array: r.Mirror.Arrays["data"]}
	// Services that start later wait for the name of the file system, which now
	// belongs to the mirror.
	if _, err := run("udevadm", "trigger", "--action=change", "--settle", to); err != nil {
		slog.Warn("the system may not see that the data moved", "error", err)
	}
	return r.save()
}

func usesDevice(show, device string) bool {
	for line := range strings.Lines(show) {
		f := strings.Fields(line)
		if len(f) > 1 && f[0] == "devid" {
			if d, err := filepath.EvalSymlinks(f[len(f)-1]); err == nil && d == device {
				return true
			}
		}
	}
	return false
}

// bootable installs the boot loader on a drive of the mirror.
func (d member) bootable() error {
	return d.onESP(func(esp string) error {
		if isEFI() {
			return installEFI(esp, false)
		}
		device, err := partition{Part: d.Part}.device()
		if err != nil {
			return err
		}
		disk, err := diskOf(device)
		if err != nil {
			return err
		}
		_, err = run("grub-install", "--boot-directory="+filepath.Dir(grubDir), "--target=i386-pc", disk)
		return err
	})
}

// nameInFirmware makes entries for all drives in the boot menu of the firmware.
// Most firmware also finds them without.
func (m *mirror) nameInFirmware() {
	if !isEFI() {
		return
	}
	out, err := run("efibootmgr")
	if err != nil {
		slog.Warn("the firmware does not tell its boot menu", "error", err)
		return
	}
	for _, n := range firmwareEntries(out) {
		if _, err := run("efibootmgr", "-q", "-B", "-b", n); err != nil {
			slog.Warn("an entry in the boot menu of the firmware stays", "error", err)
		}
	}
	for i := len(m.Drives) - 1; i >= 0; i-- {
		device, err := partition{Part: m.Drives[i].Part}.device()
		if err != nil {
			continue
		}
		disk, err := diskOf(device)
		if err != nil {
			continue
		}
		err = m.Drives[i].onESP(func(esp string) error {
			files, err := filepath.Glob(filepath.Join(esp, "EFI/BOOT/BOOT*.EFI"))
			if err != nil || len(files) == 0 {
				return errors.New("no boot loader on " + disk)
			}
			_, err = run("efibootmgr", "-q", "-c", "-d", disk, "-p", "1", "-L", fmt.Sprintf("%s %d", firmwareLabel, i+1), "-l", `\EFI\BOOT\`+filepath.Base(files[0]))
			return err
		})
		if err != nil {
			slog.Warn("the firmware takes no entry for a drive", "drive", disk, "error", err)
		}
	}
}

const (
	firmwareLabel    = "Kuvryn Guard drive"
	oldFirmwareLabel = "NG Firewall drive" // from before the product had its name
)

// firmwareEntries finds the entries of the installer and our own.
func firmwareEntries(list string) []string {
	var out []string
	for line := range strings.Lines(list) {
		rest, ok := strings.CutPrefix(line, "Boot")
		if !ok || len(rest) < 5 {
			continue
		}
		label, _, _ := strings.Cut(strings.TrimLeft(rest[4:], "* "), "\t")
		if _, err := strconv.ParseUint(rest[:4], 16, 16); err == nil && (strings.TrimSpace(label) == "debian" || strings.HasPrefix(label, firmwareLabel) || strings.HasPrefix(label, oldFirmwareLabel)) {
			out = append(out, rest[:4])
		}
	}
	return out
}

// addDrive erases a drive and makes it part of the mirror. Drives that failed or
// are gone are forgotten.
func (r root) addDrive(disk string, s State) error {
	size, err := mib(disk)
	if err != nil {
		return err
	}
	if need := needs(r.Mirror.Sizes); size < need {
		return fmt.Errorf("the drive %s is too small. It needs %d MB", disk, need<<20/1e6)
	}
	_ = Job{Step: StepAdd}.saveDrives()
	// A drive that dropped out is still known.
	if err := r.forgetDrives(func(d drive) bool {
		return d.state != driveGood && d.state != driveRebuilding || d.path == disk && d.state == driveFailed
	}); err != nil {
		return err
	}
	added, err := prepare(disk, r.Mirror.Sizes)
	if err != nil {
		return err
	}
	r.Mirror.Drives = append(r.Mirror.Drives, added)
	// Saved first: a drive that is only half added shows as failed.
	if err := r.save(); err != nil {
		return err
	}
	for i, name := range arrays {
		device, err := arrayDevice(r.Mirror.Arrays[name])
		if err != nil {
			return err
		}
		if n := len(r.Mirror.Drives); n > 2 {
			if _, err := run("mdadm", "--grow", device, fmt.Sprintf("--raid-devices=%d", n)); err != nil {
				return err
			}
		}
		if _, err := run("mdadm", device, "--add", partOf(disk, firstArray+i)); err != nil {
			return err
		}
	}
	return r.settleDrives(s)
}

// settleDrives gives every drive what it needs to start the firewall.
func (r root) settleDrives(s State) error {
	env, err := readEnv()
	if err != nil {
		return err
	}
	if err := errors.Join(r.save(), env.save(), writeMenu(r, s.Systems)); err != nil {
		return err
	}
	worked := false
	var bad error
	for _, d := range r.Mirror.Drives {
		err := d.bootable()
		worked, bad = worked || err == nil, errors.Join(bad, err)
	}
	if !worked {
		return bad
	}
	if bad != nil {
		slog.Error("a drive has no boot loader", "error", bad)
	}
	r.Mirror.nameInFirmware()
	return nil
}

// forgetDrives takes drives out of the mirror.
func (r root) forgetDrives(which func(drive) bool) error {
	var stay []member
	var leave []drive
	for _, d := range r.Mirror.drives() {
		if which(d) {
			leave = append(leave, d)
		} else {
			stay = append(stay, d.member)
		}
	}
	if len(leave) == 0 {
		return nil
	}
	if !slices.ContainsFunc(r.Mirror.drives(), func(d drive) bool { return d.state == driveGood && !which(d) }) {
		return errors.New("no other drive has everything")
	}
	for _, name := range arrays {
		device, err := arrayDevice(r.Mirror.Arrays[name])
		if err != nil {
			return err
		}
		for _, d := range leave {
			part := d.parts[name]
			if part == "" {
				continue
			}
			_, _ = run("mdadm", device, "--fail", part) // it may have failed already
			if _, err := run("mdadm", device, "--remove", part); err != nil {
				return err
			}
		}
		// Parts of drives that are gone have no name any more.
		_, _ = run("mdadm", device, "--fail", "detached")
		_, _ = run("mdadm", device, "--remove", "detached")
		_, _ = run("mdadm", device, "--remove", "failed")
		if _, err := run("mdadm", "--grow", device, fmt.Sprintf("--raid-devices=%d", max(2, len(stay)))); err != nil {
			return err
		}
	}
	r.Mirror.Drives = stay
	return r.save()
}

// RemoveDrive takes a drive out of the mirror, so it can be unplugged. The word
// missing stands for those that are gone.
func RemoveDrive(disk string) error {
	r, s, err := ready()
	if err != nil {
		return err
	}
	if r.Mirror == nil || r.Mirror.First != nil {
		return errors.New("the drives are not mirrored")
	}
	_ = Job{Step: StepRemove}.saveDrives()
	found := false
	which := func(d drive) bool {
		hit := d.path == disk || d.path == "" && disk == Missing
		found = found || hit
		return hit
	}
	if err := r.forgetDrives(which); err != nil {
		return err
	}
	if !found {
		return errors.New("this drive is not part of the mirror")
	}
	if disk != Missing {
		// It must neither start nor join again.
		for n := 1; n < firstArray+len(arrays); n++ {
			_, _ = run("wipefs", "-aq", partOf(disk, n))
		}
		if _, err := run("wipefs", "-aq", disk); err != nil {
			slog.Error("the drive was taken out but not erased", "error", err)
		}
	}
	return r.settleDrives(s)
}

// Missing stands for all drives of the mirror that are gone.
const Missing = "missing"
