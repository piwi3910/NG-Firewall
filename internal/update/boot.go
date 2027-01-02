package update

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// GRUB decides which system starts, and notes that it tried a new one before
// it hands over. Its files are on the partition of the configuration, which both
// systems use. Variables in its environment:
//
//	good   the system to start
//	trial  the system to start once instead
//	tried  1 when that start has happened
//
// GRUB cannot write to an array. So on mirrored drives, each has a copy on the
// partition that the firmware reads. The one with the highest number counts,
// because a drive may have been away for a while.
const (
	envGood, envTrial, envTried = "good", "trial", "tried"
	envNumber                   = "number"
	envHeader                   = "# GRUB Environment Block\n"
	envSize                     = 1024
)

// A trial has this many seconds before the kernel restarts the machine,
// whatever hangs. The health check gives up earlier. A slow machine can have
// another number in the file.
const (
	trialSeconds     = 900
	trialSecondsFile = "/etc/kvguard/trial-seconds"
)

func secondsForTrial() int {
	b, _ := os.ReadFile(trialSecondsFile)
	if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n >= 60 && n <= 65535 {
		return n
	}
	return trialSeconds
}

type grubEnv map[string]string

func parseEnv(b []byte) grubEnv {
	e := grubEnv{}
	for l := range strings.Lines(string(b)) {
		if k, v, ok := strings.Cut(strings.TrimRight(l, "\n"), "="); ok && !strings.HasPrefix(l, "#") {
			e[k] = v
		}
	}
	return e
}

func (e grubEnv) bytes() ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(envHeader)
	keys := make([]string, 0, len(e))
	for k := range e {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		if e[k] != "" {
			fmt.Fprintf(&b, "%s=%s\n", k, e[k])
		}
	}
	if b.Len() > envSize {
		return nil, errors.New("the environment of the boot loader is full")
	}
	return append(b.Bytes(), bytes.Repeat([]byte("#"), envSize-b.Len())...), nil
}

func readEnv() (grubEnv, error) {
	if l, err := readLayout(); err == nil && l.Mirror != nil {
		return l.Mirror.readEnv()
	}
	b, err := os.ReadFile(filepath.Join(grubDir, "grubenv"))
	return parseEnv(b), err
}

func (e grubEnv) save() error {
	if l, err := readLayout(); err == nil && l.Mirror != nil {
		return l.Mirror.saveEnv(e)
	}
	return e.saveIn(grubDir)
}

func (e grubEnv) saveIn(dir string) error {
	b, err := e.bytes()
	if err != nil {
		return err
	}
	if err := store.Write(filepath.Join(dir, "grubenv"), b, 0o600); err != nil {
		return err
	}
	return settle(dir)
}

// settle writes everything of the file system with path to its final place. The
// boot loader cannot read what is only in the journal.
func settle(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := unix.Syncfs(int(f.Fd())); err != nil {
		return err
	}
	const freeze, thaw = 0xC0045877, 0xC0045878
	if err := unix.IoctlSetInt(int(f.Fd()), freeze, 0); err != nil {
		return fmt.Errorf("flushing the journal: %w", err)
	}
	return unix.IoctlSetInt(int(f.Fd()), thaw, 0)
}

const menuHead = `# Written by kvguard-update. Each system has its kernel in /boot/ngfw.cfg.
# Nobody may change an entry or use the command line here. To rescue a system,
# start the installation medium.
set superusers=""
export superusers
insmod part_gpt
insmod part_msdos
insmod ext2
insmod loadenv
insmod search_fs_uuid
insmod linux
insmod gzio
if [ "$grub_platform" = efi ]; then insmod all_video; fi
%s
good=%s
%stimeout=3
default="$good"
fallback=0
# A new system starts once. Without the note that it did, it does not start.
if [ -n "$trial" -a "$tried" != 1 ]; then
	tried=1
	if remember; then
		default="$trial"
		fallback="$good"
		on_trial="$trial"
	fi
fi
function start_system {
	extra=
	if [ "$1" = "$on_trial" ]; then
		extra="ngfw.trial=%d panic=30 oops=panic softlockup_panic=1"
	fi
	search --no-floppy --fs-uuid --set=disk "$2"
	source ($disk)/boot/ngfw.cfg
}
`

const envOnePlace = `load_env good trial tried
function remember {
	save_env tried
}
`

// envOnDrives has the file systems of all drives in the place of %[1]s.
const envOnDrives = `insmod fat
insmod mdraid1x
insmod test
best=0
best_good="$good"
for id in %[1]s; do
	unset drive
	number=0
	good=
	trial=
	tried=
	if search --no-floppy --fs-uuid --set=drive "$id"; then
		load_env -f "($drive)/ngfw/grubenv" number good trial tried
	fi
	if [ "$number" -gt "$best" ]; then
		best="$number"
		best_good="$good"
		best_trial="$trial"
		best_tried="$tried"
	elif [ "$number" -eq "$best" -a "$tried" = 1 ]; then
		best_tried=1
	fi
done
good="$best_good"
trial="$best_trial"
tried="$best_tried"
function remember {
	saved=0
	for id in %[1]s; do
		unset drive
		if search --no-floppy --fs-uuid --set=drive "$id"; then
			if save_env -f "($drive)/ngfw/grubenv" tried; then saved=1; fi
		fi
	done
	[ "$saved" = 1 ]
}
`

// handOver starts the copy of the system on a mirror, while that is on trial.
const handOver = `menuentry 'Kuvryn Guard on mirrored drives' --unrestricted --id '` + mirrorEntry + `' {
	insmod mdraid1x
	search --no-floppy --fs-uuid --set=root '%s'
	set prefix=($root)/boot/grub
	configfile $prefix/grub.cfg
}
`

// menu returns the boot menu. The first entry is the running system.
func menu(l layout, running, serial string, systems []System) string {
	var b strings.Builder
	env := envOnePlace
	if l.Mirror != nil {
		env = fmt.Sprintf(envOnDrives, strings.Join(l.Mirror.envs(), " "))
	}
	fmt.Fprintf(&b, menuHead, serial, running, env, secondsForTrial())
	sorted := slices.Clone(systems)
	slices.SortStableFunc(sorted, func(a, b System) int {
		if a.Name == running {
			return -1
		} else if b.Name == running {
			return 1
		}
		return b.Installed.Compare(a.Installed)
	})
	for _, s := range sorted {
		note := ""
		if s.Failed {
			note = " (did not work)"
		}
		fmt.Fprintf(&b, "menuentry 'Kuvryn Guard %s%s' --unrestricted --id '%s' {\n\tstart_system '%s' '%s'\n}\n", s.Version, note, s.Name, s.Name, l.Systems[s.Name].FS)
	}
	if l.Next != "" {
		fmt.Fprintf(&b, handOver, l.Next)
	}
	return b.String()
}

var serialRE = regexp.MustCompile(`console=ttyS([0-9]),([0-9]+)`)

// serialMenu shows the menu on the serial console that the kernel uses. UEFI
// firmware does that itself.
func serialMenu(cmdline string) string {
	m := serialRE.FindStringSubmatch(cmdline)
	if m == nil {
		return ""
	}
	return fmt.Sprintf("if [ \"$grub_platform\" = pc ]; then\n\tinsmod serial\n\tserial --unit=%s --speed=%s\n\tterminal_input console serial\n\tterminal_output console serial\nfi", m[1], m[2])
}

func writeMenu(r root, systems []System) error { return writeMenuIn(grubDir, r, systems) }

func writeMenuIn(dir string, r root, systems []System) error {
	cmdline, _ := os.ReadFile(cmdlineFile)
	if err := store.Write(filepath.Join(dir, "grub.cfg"), []byte(menu(r.layout, r.system, serialMenu(string(cmdline)), systems)), 0o600); err != nil {
		return err
	}
	return settle(dir)
}

// cmdlineFile has the kernel arguments of this machine.
const cmdlineFile = "/etc/kvguard/cmdline"

// Entry writes how the boot loader starts the system it runs in. The kernel
// arguments that name the disk come from /etc/fstab, because this also runs
// where the disk is not visible.
func Entry() (err error) {
	fstab, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return err
	}
	id := rootID(string(fstab))
	if id == "" {
		return errors.New("/etc/fstab does not name the root file system by its UUID")
	}
	kernel, err := newestKernel("/boot")
	if err != nil {
		return err
	}
	cmdline, err := os.ReadFile(cmdlineFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A running system has its kernel where nothing can change it.
	var at unix.Statfs_t
	if e := unix.Statfs("/boot", &at); e == nil && at.Flags&unix.ST_RDONLY != 0 {
		if err := unix.Mount("", "/boot", "", unix.MS_REMOUNT|unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("making /boot writable: %w", err)
		}
		defer func() {
			err = errors.Join(err, unix.Mount("", "/boot", "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""))
		}()
	}
	_, dtb := os.Stat("/boot/ngfw.dtb")
	if err := store.Write("/boot/ngfw.cfg", []byte(entry(id, kernel, string(cmdline), dtb == nil, graphics())), 0o644); err != nil {
		return err
	}
	// Also for the files of a new kernel, which the boot loader has to find.
	return settle("/boot")
}

// hardening is for every start. Nothing may change the running kernel: only
// modules signed by Debian load, not even root can write to its memory.
func hardening(graphics bool) string {
	s := "lockdown=integrity debugfs=off"
	if runtime.GOARCH == "amd64" {
		// The screen shows only text, for which the picture of the firmware is
		// enough. A graphics driver without its firmware leaves it black.
		s += " vsyscall=none"
		if !graphics {
			s += " nomodeset"
		}
	}
	return s
}

func entry(id, kernel, cmdline string, deviceTree, graphics bool) string {
	args := strings.Fields(cmdline)
	if graphics {
		args = slices.DeleteFunc(args, func(a string) bool { return a == "nomodeset" })
	}
	var b strings.Builder
	b.WriteString("# Written by kvguard-update, for the boot loader. Kernel arguments: " + cmdlineFile + "\n")
	fmt.Fprintf(&b, "linux ($disk)/boot/vmlinuz-%s root=UUID=%s ro %s %s $extra\n", kernel, id, hardening(graphics), strings.Join(args, " "))
	fmt.Fprintf(&b, "initrd ($disk)/boot/initrd.img-%s\n", kernel)
	if deviceTree {
		b.WriteString("devicetree ($disk)/boot/ngfw.dtb\n")
	}
	return b.String()
}

// newestKernel returns the version of the newest kernel that can start.
func newestKernel(dir string) (string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "vmlinuz-*"))
	if err != nil {
		return "", err
	}
	best := ""
	for _, f := range files {
		v := strings.TrimPrefix(filepath.Base(f), "vmlinuz-")
		if _, err := os.Stat(filepath.Join(dir, "initrd.img-"+v)); err != nil {
			continue
		}
		if best == "" || newer(v, best) {
			best = v
		}
	}
	if best == "" {
		return "", errors.New("there is no kernel")
	}
	return best, nil
}

// newer compares versions the way Debian does.
func newer(a, b string) bool {
	return exec.Command("dpkg", "--compare-versions", a, "gt", b).Run() == nil
}

func rootID(fstab string) string {
	for l := range strings.Lines(fstab) {
		if f := strings.Fields(l); len(f) > 3 && f[1] == "/" {
			if id, ok := strings.CutPrefix(f[0], "UUID="); ok {
				return strings.Trim(id, `"`)
			}
		}
	}
	return ""
}

// moveRoot makes fstab of a copied system mount what belongs to that system.
func moveRoot(fstab, from, to string, l layout) string {
	var b strings.Builder
	for line := range strings.Lines(fstab) {
		if f := strings.Fields(line); len(f) > 3 && !strings.HasPrefix(f[0], "#") {
			if f[1] == "/" {
				line = strings.Replace(line, l.Systems[from].FS, l.Systems[to].FS, 1)
			}
			for _, v := range own {
				if f[1] == v.dir {
					line = strings.Replace(line, "subvol="+v.subvolume+from, "subvol="+v.subvolume+to, 1)
				}
			}
		}
		b.WriteString(line)
	}
	return b.String()
}
