package update

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/piwi3910/NG-Firewall/internal/store"
)

// Where the installer mounts the partitions that this program prepares.
const (
	freshB    = "/mnt/b"
	freshData = "/mnt/data"
)

// Setup prepares a new installation for updates. It runs once, in the new
// system. That has / and /var/lib/ngfw on ext4 partitions, and the partitions
// for the other system and for data on freshB and freshData. If those are
// missing, Disk adds them later. Without grub, the caller installs the boot
// loader with the boot directory /var/lib/ngfw/boot.
func Setup(grub bool) error {
	for _, dir := range []string{"/", configDir} {
		if fs, err := run("findmnt", "-nro", "FSTYPE", "--mountpoint", dir); err != nil || fs != "ext4" {
			return fmt.Errorf("%s must be an ext4 partition of its own", dir)
		}
	}
	device, err := deviceOf("/")
	if err != nil {
		return err
	}
	p, err := probe(device)
	if err != nil {
		return err
	}
	l := layout{Systems: map[string]partition{slotA: p}}
	if err := takeOverGrub(device, grub); err != nil {
		return err
	}
	if err := Entry(); err != nil {
		return err
	}
	version, err := versionOf("/")
	if err != nil {
		return err
	}
	s := State{Systems: []System{{Name: slotA, Version: version, Installed: time.Now(), Started: true}}}
	if err := errors.Join(os.MkdirAll(Dir, 0o700), s.save(), l.save(), grubEnv{envGood: slotA}.save(), writeMenu(root{l, slotA, device}, s.Systems)); err != nil {
		return err
	}
	b, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return err
	}
	if err := store.Write("/etc/fstab", []byte(restrict(string(b))), 0o644); err != nil {
		return err
	}
	data, err := deviceOf(freshData)
	if err != nil {
		return nil //nolint:nilerr // Disk adds it later
	}
	second, err := deviceOf(freshB)
	if err != nil {
		return err
	}
	for _, dir := range []string{freshB, freshData} {
		if err := errors.Join(unix.Unmount(dir, 0), os.Remove(dir)); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	return l.complete(second, data)
}

// restrict changes fstab of the installer: nothing on the partition of the
// configuration is a program, and the new partitions are not for everybody.
func restrict(fstab string) string {
	var b strings.Builder
	for line := range strings.Lines(fstab) {
		f := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "# "+freshB+" was on"), strings.HasPrefix(line, "# "+freshData+" was on"):
			continue
		case len(f) < 4 || strings.HasPrefix(line, "#"):
		case f[1] == freshB || f[1] == freshData:
			continue
		case f[1] == configDir && !strings.Contains(f[3], "noexec"):
			f[3] += ",nosuid,nodev,noexec"
			line = strings.Join(f, " ") + "\n"
		}
		b.WriteString(line)
	}
	return b.String()
}

// Disk formats partitions for the other system and for data, and starts using
// them at the next start. On a small disk there is no other system, so second is
// empty. It can be repeated until it worked once.
func Disk(second, data string) error {
	if DiskReady() {
		return errors.New("the disk is complete already")
	}
	var l layout
	if err := store.ReadJSON(layoutFile(), &l); err != nil {
		return err
	}
	if second != "" {
		if _, err := run("mkfs.ext4", "-q", "-F", "-L", "ngfw-"+slotB, second); err != nil {
			return err
		}
	}
	if _, err := run("mkfs.btrfs", "-q", "-f", "-L", "ngfw-data", data); err != nil {
		return err
	}
	return l.complete(second, data)
}

// DiskReady says whether the data partition is in use.
func DiskReady() bool {
	b, _ := os.ReadFile("/etc/fstab")
	return strings.Contains(string(b), "subvol="+shared[0].subvolume)
}

func (l layout) complete(second, data string) (err error) {
	first, err := deviceOf("/")
	if err != nil {
		return err
	}
	if l.Systems[slotA], err = probe(first); err != nil {
		return err
	}
	if second != "" {
		if l.Systems[slotB], err = probe(second); err != nil {
			return err
		}
	}
	if l.Data, err = probe(data); err != nil {
		return err
	}
	for _, p := range append(slices.Collect(maps.Values(l.Systems)), l.Data) {
		if p.Part == "" {
			return errors.New("the system and the data must be on partitions")
		}
	}
	if err := l.save(); err != nil {
		return err
	}
	disk, unmount, err := mountTemporarily(data, "btrfs", false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unmount(), settle(configDir)) }()
	b, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return err
	}
	fstab := strings.TrimRight(string(b), "\n") + "\n"
	volumes := slices.Clone(shared)
	for _, v := range own {
		v.subvolume += slotA
		volumes = append(volumes, v)
	}
	for _, v := range volumes {
		to := filepath.Join(disk, v.subvolume)
		if _, err := run("btrfs", "subvolume", "create", to); err != nil {
			return err
		}
		if _, err := os.Stat(v.dir); errors.Is(err, os.ErrNotExist) {
			if err := errors.Join(os.Mkdir(v.dir, v.mode), os.Chmod(v.dir, v.mode)); err != nil { //nolint:gosec // some are for everybody
				return err
			}
		}
		// Also takes over the owner and mode of the directory itself.
		if _, err := run("cp", "-aT", v.dir, to); err != nil {
			return err
		}
		fstab += fmt.Sprintf("UUID=%s %s btrfs subvol=%s,%s 0 0\n", l.Data.FS, v.dir, v.subvolume, v.options)
	}
	unix.Sync()
	return store.Write("/etc/fstab", []byte(fstab), 0o644)
}

func takeOverGrub(device string, install bool) error {
	if err := os.MkdirAll(grubDir, 0o700); err != nil {
		return err
	}
	// Whoever installs the boot loader again without knowing better, such as a
	// Debian package, then still does it right.
	if fi, err := os.Lstat("/boot/grub"); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		if err := errors.Join(os.RemoveAll("/boot/grub"), os.Symlink(grubDir, "/boot/grub")); err != nil {
			return err
		}
	}
	// Debian's own menu knows nothing of trials.
	if _, err := os.Stat("/usr/sbin/update-grub"); err == nil {
		if _, err := run("dpkg-divert", "--package", "ngfw", "--divert", "/usr/sbin/update-grub.debian", "--rename", "/usr/sbin/update-grub"); err != nil {
			return err
		}
		if err := os.Symlink("/usr/lib/ngfw/update-grub", "/usr/sbin/update-grub"); err != nil {
			return err
		}
	}
	// The package grub-pc must not look for the disk while an update installs
	// it in a copy of the system.
	if _, err := run("sh", "-c", `dpkg-query -W grub-pc >/dev/null 2>&1 || exit 0
printf 'grub-pc grub-pc/install_devices multiselect\ngrub-pc grub-pc/install_devices_empty boolean true\n' | debconf-set-selections`); err != nil {
		return err
	}
	if _, err := os.Stat(cmdlineFile); errors.Is(err, os.ErrNotExist) {
		b, _ := os.ReadFile("/etc/default/grub")
		if err := os.MkdirAll(filepath.Dir(cmdlineFile), 0o755); err != nil {
			return err
		}
		if err := store.Write(cmdlineFile, []byte(grubCmdline(string(b))+"\n"), 0o644); err != nil {
			return err
		}
	}
	if !install {
		return nil
	}
	if _, err := os.Stat("/sys/firmware/efi"); err == nil {
		return installEFI("/boot/efi", true)
	}
	disk, err := run("lsblk", "-nro", "PKNAME", device)
	if err != nil {
		return err
	}
	_, err = run("grub-install", "--boot-directory="+filepath.Dir(grubDir), "--target=i386-pc", "/dev/"+strings.Fields(disk)[0])
	return err
}

// installEFI puts the boot loader on the partition of the firmware mounted at esp:
// the one that Microsoft and Debian signed, if the packages have it, so that Secure
// Boot accepts it. The second file name starts without an entry in the firmware.
func installEFI(esp string, entry bool) error {
	args := []string{"--boot-directory=" + filepath.Dir(grubDir), "--efi-directory=" + esp, "--bootloader-id=debian", "--force-extra-removable"}
	if !entry {
		args = append(args, "--no-nvram")
	}
	_, err := run("grub-install", args...)
	if err != nil && entry {
		// Some firmware refuses new entries, and then has the second name.
		slog.Warn("no entry for the boot loader in the firmware", "error", err)
		_, err = run("grub-install", append(args, "--no-nvram")...)
	}
	return err
}

// signedLoader makes the boot loader one that Secure Boot accepts, for firewalls
// that were installed without it.
func signedLoader() error {
	if runtime.GOARCH != "amd64" {
		return nil
	}
	want, err := os.ReadFile("/usr/lib/shim/shimx64.efi.signed")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	refresh := func(esp string, entry bool) error {
		now, err := os.ReadFile(filepath.Join(esp, "EFI/BOOT/BOOTX64.EFI"))
		if errors.Is(err, os.ErrNotExist) {
			return nil // starts with BIOS
		} else if err != nil || bytes.Equal(now, want) {
			return err
		}
		slog.Info("making the boot loader fit for Secure Boot", "partition", esp)
		return installEFI(esp, entry)
	}
	l, err := readLayout()
	if err != nil {
		return err
	}
	if l.Mirror == nil {
		return refresh("/boot/efi", true)
	}
	// Each drive of a mirror has its own, and starts by the second file name.
	var errs []error
	for _, d := range l.Mirror.Drives {
		if _, err := (partition{Part: d.Part}).device(); err != nil {
			continue // it failed or is missing
		}
		errs = append(errs, d.onESP(func(esp string) error { return refresh(esp, false) }))
	}
	return errors.Join(errs...)
}

var grubLineRE = regexp.MustCompile(`(?m)^(GRUB_CMDLINE_LINUX|GRUB_CMDLINE_LINUX_DEFAULT)=["']?([^"'\n]*)`)

// grubCmdline finds the kernel arguments in /etc/default/grub.
func grubCmdline(defaults string) string {
	var words []string
	for _, m := range grubLineRE.FindAllStringSubmatch(defaults, -1) {
		for _, w := range strings.Fields(m[2]) {
			if !slices.Contains(words, w) {
				words = append(words, w)
			}
		}
	}
	return strings.Join(words, " ")
}
