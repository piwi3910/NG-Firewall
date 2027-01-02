package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestASystemTakesTheNamesOfNow(t *testing.T) {
	root := t.TempDir()
	const fstab = "UUID=a / ext4 defaults 0 1\nUUID=c /var/lib/ngfw ext4 nodev 0 2\nUUID=d /var/lib/ngfw-volumes btrfs subvol=@volumes,nodev 0 0\n" +
		"UUID=d /var/lib/ngfw-dns btrfs subvol=@dns-b,nodev 0 0\nUUID=d /var/log btrfs subvol=@log 0 0\n# /var/lib/ngfw was here\n"
	put(t, filepath.Join(root, "etc/fstab"), fstab)
	put(t, filepath.Join(root, "etc/pam.d/login"), "auth requisite pam_exec.so quiet expose_authtok /usr/lib/ngfw/ngfw-login password\n")
	put(t, filepath.Join(root, "etc/ngfw/cmdline"), "nomodeset\n")
	put(t, filepath.Join(root, "etc/ngfw/generated/apps.json"), "{}")
	put(t, filepath.Join(root, "var/log/ngfw/update.log"), "before\n")
	put(t, filepath.Join(root, "var/lib/ngfw-snmp/snmpd.conf"), "boots 3\n")
	put(t, filepath.Join(root, "var/cache/ngfw/ips/list"), "x\n")
	put(t, filepath.Join(root, "etc/systemd/system/multi-user.target.wants/ngfwd.service"), "")
	put(t, filepath.Join(root, "etc/systemd/system/multi-user.target.wants/frr.service"), "")
	for _, d := range []string{"var/lib/ngfw", "var/lib/ngfw-volumes", "boot"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/var/lib/ngfw/boot/grub", filepath.Join(root, "boot/grub")); err != nil {
		t.Fatal(err)
	}
	// A second time changes nothing.
	for range 2 {
		if err := adopt(root); err != nil {
			t.Fatal(err)
		}
		want := strings.NewReplacer("/var/lib/ngfw ext4", "/var/lib/kvguard ext4", "/var/lib/ngfw-", "/var/lib/kvguard-").Replace(fstab)
		has(t, filepath.Join(root, "etc/fstab"), want)
		has(t, filepath.Join(root, "etc/pam.d/login"), "auth requisite pam_exec.so quiet expose_authtok /usr/lib/kvguard/kvguard-login password\n")
		has(t, filepath.Join(root, "etc/kvguard/cmdline"), "nomodeset\n")
		if _, err := os.Stat(filepath.Join(root, "etc/kvguard/generated")); err == nil {
			t.Error("it took over what the control service makes")
		}
		has(t, filepath.Join(root, "var/log/kvguard/update.log"), "before\n")
		has(t, filepath.Join(root, "var/log/ngfw/update.log"), "before\n")
		has(t, filepath.Join(root, "var/lib/kvguard-snmp/snmpd.conf"), "boots 3\n")
		has(t, filepath.Join(root, "var/cache/kvguard/ips/list"), "x\n")
		if to, _ := os.Readlink(filepath.Join(root, "boot/grub")); to != grubDir {
			t.Error("the boot loader's files are at", to)
		}
		if fi, err := os.Stat(filepath.Join(root, "var/lib/kvguard-volumes")); err != nil || fi.Mode().Perm() != 0o700 {
			t.Error("the directory of volumes:", fi, err)
		}
		if l, _ := filepath.Glob(filepath.Join(root, "etc/systemd/system/*/*")); len(l) != 1 {
			t.Error("services that start:", l)
		}
	}
}

func TestANewInstallationHasNothingToMove(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "etc/fstab"), "UUID=c /var/lib/kvguard ext4 nodev 0 2\n")
	if err := adopt(root); err != nil {
		t.Fatal(err)
	}
	if l, _ := os.ReadDir(filepath.Join(root, "var")); len(l) > 0 {
		t.Error("it made something:", l)
	}
}

func TestTheSystemOfBeforeChecksAConfiguration(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "usr/sbin/ngfwd"), "#!/bin/sh\n[ \"$1 $2 $3\" = '-check -state /x' ]\n")
	if err := os.Chmod(filepath.Join(root, "usr/sbin/ngfwd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := understands(root, "/x"); err != nil {
		t.Error(err)
	}
	if understands(root, "/y") == nil {
		t.Error("its answer does not count")
	}
}
