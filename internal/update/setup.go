package update

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/piwi3910/NG-Firewall/internal/store"
)

// Setup prepares a new installation for updates. It runs once, in the new
// system, which has / on Btrfs and /var/lib/ngfw on ext4. Without grub, the
// caller installs the boot loader with the boot directory /var/lib/ngfw/boot.
func Setup(grub bool) error {
	r, err := findRoot()
	if err != nil {
		return err
	}
	if fs, err := run("findmnt", "-nro", "FSTYPE", configDir); err != nil || fs != "ext4" {
		return fmt.Errorf("%s must be an ext4 partition of its own", configDir)
	}
	disk, unmount, err := r.mountDisk()
	if err != nil {
		return err
	}
	defer unmount()
	if err := share(r, disk); err != nil {
		return err
	}
	if err := takeOverGrub(r, grub); err != nil {
		return err
	}
	if err := Entry(); err != nil {
		return err
	}
	version, err := versionOf("/")
	if err != nil {
		return err
	}
	s := State{Systems: []System{{Name: r.system, Version: version, Installed: time.Now(), Started: true}}}
	// Dir is not mounted yet.
	if err := store.WriteJSON(filepath.Join(disk, "@updates", stateFile), s); err != nil {
		return err
	}
	if err := errors.Join(grubEnv{envGood: r.system}.save(), writeMenu(r, s.Systems)); err != nil {
		return err
	}
	unix.Sync()
	return nil
}

// share moves the directories that all systems use to subvolumes of their own.
func share(r root, disk string) error {
	b, err := os.ReadFile("/etc/fstab")
	if err != nil {
		return err
	}
	fstab := strings.TrimRight(string(b), "\n") + "\n"
	for _, s := range shared {
		if strings.Contains(fstab, "subvol="+s.subvolume) {
			continue
		}
		to := filepath.Join(disk, s.subvolume)
		if _, err := run("btrfs", "subvolume", "create", to); err != nil {
			return err
		}
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return err
		}
		// Also takes over the owner and mode of the directory itself.
		if _, err := run("cp", "-aT", s.dir, to); err != nil {
			return err
		}
		fstab += fmt.Sprintf("UUID=%s %s btrfs defaults,subvol=%s 0 0\n", r.id, s.dir, s.subvolume)
	}
	return store.Write("/etc/fstab", []byte(moveRoot(fstab, r.system)), 0o644)
}

func takeOverGrub(r root, install bool) error {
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
	args := []string{"--boot-directory=" + filepath.Dir(grubDir)}
	if _, err := os.Stat("/sys/firmware/efi"); err == nil {
		// The entry in the firmware is from the installer. The other file name
		// starts without such an entry.
		args = append(args, "--efi-directory=/boot/efi", "--bootloader-id=debian", "--force-extra-removable", "--no-nvram")
	} else {
		disk, err := run("lsblk", "-nro", "PKNAME", r.device)
		if err != nil {
			return err
		}
		args = append(args, "--target=i386-pc", "/dev/"+strings.Fields(disk)[0])
	}
	_, err := run("grub-install", args...)
	return err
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
