package update

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func made(t *testing.T) (file []byte, key ed25519.PublicKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, text := range map[string]string{"Packages": "Package: kvguard\n", "ngfw_1%3a2.0~rc1_amd64.deb": "the package"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	if err := Pack(&b, Manifest{Version: "2.0~rc1", Architecture: "amd64", Built: time.Now(), Install: []string{"ngfw"}}, dir, private); err != nil {
		t.Fatal(err)
	}
	return b.Bytes(), public
}

// rewrite passes every part of an update through f, which can change or drop it.
func rewrite(t *testing.T, file []byte, f func(name string, b []byte) (string, []byte)) []byte {
	t.Helper()
	var out bytes.Buffer
	r, w := tar.NewReader(bytes.NewReader(file)), tar.NewWriter(&out)
	for {
		h, err := r.Next()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(r)
		name, b := f(h.Name, b)
		if name == "" {
			continue
		}
		if err := w.WriteHeader(&tar.Header{Name: name, Size: int64(len(b)), Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}
	_ = w.Close()
	return out.Bytes()
}

func TestUpdateFile(t *testing.T) {
	file, key := made(t)
	keys := []ed25519.PublicKey{key}
	dir := t.TempDir()
	m, err := Unpack(bytes.NewReader(file), keys, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ngfw_1%3a2.0~rc1_amd64.deb")); m.Version != "2.0~rc1" || string(b) != "the package" {
		t.Errorf("unpacked %+v and %q", m, b)
	}
	// The start is enough to know the version.
	if m, err := ReadManifest(bytes.NewReader(file[:3072]), keys); err != nil || m.Size() == 0 {
		t.Errorf("reading the start: %+v, %v", m, err)
	}

	other, _, _ := ed25519.GenerateKey(nil)
	same := func(n string, b []byte) (string, []byte) { return n, b }
	bad := map[string]struct {
		file []byte
		keys []ed25519.PublicKey
	}{
		"another key": {file, []ed25519.PublicKey{other}},
		"no key":      {file, nil},
		"cut off":     {file[:len(file)-2048], keys},
		"empty":       {nil, keys},
		"not a tar":   {[]byte(strings.Repeat("hello", 1000)), keys},
		"other version": {rewrite(t, file, func(n string, b []byte) (string, []byte) {
			return n, bytes.Replace(b, []byte("2.0~rc1"), []byte("2.0~rc2"), 1)
		}), keys},
		"other package": {rewrite(t, file, func(n string, b []byte) (string, []byte) {
			return n, bytes.Replace(b, []byte("the package"), []byte("THE package"), 1)
		}), keys},
		"missing package": {rewrite(t, file, func(n string, b []byte) (string, []byte) {
			if strings.HasSuffix(n, ".deb") {
				return "", nil
			}
			return n, b
		}), keys},
		"extra file": {rewrite(t, append(rewrite(t, file, same)[:len(rewrite(t, file, same))-1024], rewrite(t, file, func(n string, b []byte) (string, []byte) {
			if n == "packages/Packages" {
				return "packages/../../etc/passwd", b
			}
			return "", nil
		})...), same), keys},
	}
	bad["new name without a signature for it"] = struct {
		file []byte
		keys []ed25519.PublicKey
	}{rewrite(t, file, func(n string, b []byte) (string, []byte) {
		return n, bytes.Replace(b, []byte(product), []byte(nextProduct), 1)
	}), keys}
	for name, x := range bad {
		if _, err := Unpack(bytes.NewReader(x.file), x.keys, t.TempDir(), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Once the product has its next name, updates have it too.
func TestUpdateFileOfNextName(t *testing.T) {
	file, _ := made(t)
	public, private, _ := ed25519.GenerateKey(nil)
	for name, want := range map[string]bool{nextProduct: true, nextModuleProduct: false, "another-firewall": false} {
		var manifest []byte
		x := rewrite(t, file, func(n string, b []byte) (string, []byte) {
			switch n {
			case manifestName:
				manifest = bytes.Replace(b, []byte(`"`+product+`"`), []byte(`"`+name+`"`), 1)
				return n, manifest
			case signatureName:
				return n, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(private, append([]byte(nextSignedAs), manifest...))))
			}
			return n, b
		})
		if m, err := Unpack(bytes.NewReader(x), []ed25519.PublicKey{public}, t.TempDir(), nil); (err == nil) != want || want && m.Product != name {
			t.Errorf("%s: %q, %v", name, m.Product, err)
		}
	}
}

func TestGrubEnvironment(t *testing.T) {
	b, err := grubEnv{envGood: "a", envTrial: "b", envTried: ""}.bytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 1024 || !bytes.HasPrefix(b, []byte("# GRUB Environment Block\ngood=a\ntrial=b\n####")) {
		t.Errorf("%d bytes: %q", len(b), b)
	}
	// As GRUB writes it.
	e := parseEnv([]byte("# GRUB Environment Block\ngood=a\ntrial=b\ntried=1\n" + strings.Repeat("#", 900)))
	if len(e) != 3 || e[envTried] != "1" || e[envTrial] != "b" {
		t.Errorf("read %v", e)
	}
}

var testLayout = layout{Systems: map[string]partition{"a": {Part: "p-a", FS: "ab-cd"}, "b": {Part: "p-b", FS: "ef-01"}}, Data: partition{Part: "p-d", FS: "da-7a"}}

func TestMoveRoot(t *testing.T) {
	const fstab = "# / was on /dev/vda3\nUUID=ab-cd /               ext4   errors=remount-ro 0       1\nUUID=da-7a /var/log btrfs subvol=@log,nodev 0 0\nUUID=da-7a /var/lib/kvguard-platform btrfs subvol=@platform-a,nodev 0 0\n"
	got := moveRoot(fstab, "a", "b", testLayout)
	if !strings.Contains(got, "UUID=ef-01 / ") || !strings.Contains(got, "subvol=@log,") || !strings.Contains(got, "subvol=@platform-b,") || !strings.HasPrefix(got, "# / was") {
		t.Error(got)
	}
	if rootID(got) != "ef-01" {
		t.Error("the file system is not found")
	}
	if back := moveRoot(got, "b", "a", testLayout); back != fstab {
		t.Error(back)
	}
}

func TestNewVolumes(t *testing.T) {
	// As version 0.1.5 has it, on system b.
	fstab := "UUID=ef-01 / ext4 errors=remount-ro 0 1\n"
	for _, v := range volumesOf("b") {
		if v.subvolume != "@ai-b" {
			fstab += v.line(testLayout)
		}
	}
	const line = "UUID=da-7a /var/lib/kvguard-ai btrfs subvol=@ai-b,nosuid,nodev,noexec 0 0\n"
	got, missing := lacking(fstab, "b", testLayout)
	if len(missing) != 1 || got != fstab+line {
		t.Error(missing, got)
	}
	if again, missing := lacking(got, "b", testLayout); len(missing) != 0 || again != got {
		t.Error(missing, again)
	}
	// An earlier version copied the line of system a without a change.
	if got, missing := lacking(fstab+strings.Replace(line, "@ai-b", "@ai-a", 1), "b", testLayout); len(missing) != 1 || got != fstab+line {
		t.Error(missing, got)
	}
}

func TestInstallerFstab(t *testing.T) {
	got := restrict("# / was on /dev/vda3 during installation\nUUID=1 / ext4 errors=remount-ro 0 1\n# /mnt/b was on /dev/vda4 during installation\nUUID=2 /mnt/b ext4 defaults 0 2\n# /mnt/data was on /dev/vda6 during installation\nUUID=3 /mnt/data btrfs defaults 0 0\nUUID=4 /var/lib/kvguard ext4 defaults 0 2\n")
	want := "# / was on /dev/vda3 during installation\nUUID=1 / ext4 errors=remount-ro 0 1\nUUID=4 /var/lib/kvguard ext4 defaults,nosuid,nodev,noexec 0 2\n"
	if got != want || restrict(got) != want {
		t.Error(got)
	}
}

func TestMenu(t *testing.T) {
	got := menu(testLayout, "a", "", []System{{Name: "b", Version: "2", Failed: true}, {Name: "a", Version: "1"}})
	a, b := strings.Index(got, "menuentry 'Kuvryn Guard 1' --unrestricted --id 'a' {\n\tstart_system 'a' 'ab-cd'\n"), strings.Index(got, "menuentry 'Kuvryn Guard 2 (did not work)' --unrestricted --id 'b' {\n\tstart_system 'b' 'ef-01'\n")
	if a < 0 || b < a || !strings.Contains(got, "\ngood=a\n") || !strings.Contains(got, "set superusers=\"\"\nexport superusers\n") {
		t.Error(got)
	}
}

func TestCopyTree(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(from, "etc/deep"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(filepath.Join(from, "etc/deep/file"), []byte("x"), 0o640), os.Symlink("deep/file", filepath.Join(from, "etc/link"))); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(from, to); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(to, "etc/link"))
	if err != nil || fi.Mode() != 0o640 || fi.Size() != 1 {
		t.Errorf("%v %v", fi, err)
	}
	if err := copyTree(filepath.Join(from, "missing"), to); err == nil {
		t.Error("a system that is not there was copied")
	}
}

func TestCommandLine(t *testing.T) {
	got := grubCmdline("GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet\"\nGRUB_CMDLINE_LINUX=\"console=ttyS0,115200 quiet\"\n#GRUB_CMDLINE_LINUX=x\n")
	if got != "quiet console=ttyS0,115200" {
		t.Error(got)
	}
	if !strings.Contains(serialMenu(got), "--unit=0 --speed=115200") || serialMenu("console=ttyAMA0,115200") != "" {
		t.Error("the menu is on the wrong console")
	}
}

func TestNewestKernel(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"vmlinuz-6.12.9-amd64", "initrd.img-6.12.9-amd64", "vmlinuz-6.12.57-amd64", "initrd.img-6.12.57-amd64", "vmlinuz-6.13.1-amd64"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The newest one has no initramfs, so it would not start.
	if v, err := newestKernel(dir); err != nil || v != "6.12.57-amd64" {
		t.Error(v, err)
	}
}

func TestCompare(t *testing.T) {
	before := Before{Interfaces: []string{"lan", "wan"}, Modules: []string{"platform"}, Failed: []string{"kvguard-old.service"}}
	for _, x := range []struct {
		now  Before
		want string
	}{
		{before, ""},
		{Before{Interfaces: []string{"wan", "lan", "new"}, Modules: []string{"ips", "platform"}}, ""},
		{Before{Interfaces: []string{"lan"}, Modules: before.Modules}, "No connection or address on wan"},
		{Before{Interfaces: before.Interfaces}, "Modules do not run: platform"},
		{Before{Interfaces: before.Interfaces, Modules: before.Modules, Failed: []string{"kvguard-old.service", "frr.service"}}, "Services do not run: frr.service"},
		{Before{Interfaces: before.Interfaces, Modules: before.Modules, Fault: true}, "The configuration could not be applied"},
	} {
		if got := compare(before, x.now); got != x.want {
			t.Errorf("%+v: %q, want %q", x.now, got, x.want)
		}
	}
}

func TestBrokenUnits(t *testing.T) {
	got := brokenUnits(`kvguardd.service loaded active running Kuvryn Guard control service
kvguard-proxy.service loaded activating auto-restart Proxy
frr.service loaded failed failed FRRouting
kvguard-platform.service loaded failed failed Kubernetes
kvguard-cloudflared.service loaded activating auto-restart Cloudflare Tunnel
kvguard-pangolin.service loaded activating auto-restart Pangolin connector
apt-daily.service loaded failed failed Daily
`)
	if !slices.Equal(got, []string{"kvguard-proxy.service", "frr.service"}) {
		t.Error(got)
	}
}

func TestRestartWhileTheMachineStops(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	for _, x := range []struct {
		reboot, state string
		ok            bool
	}{
		{"exit 0", "running", true},
		{"kill -TERM $$", "running", true},
		{"exit 1", "stopping", true},
		{"exit 1", "running", false},
		{"exit 1", "degraded", false},
	} {
		script := "#!/bin/sh\nif [ $1 = reboot ]; then " + x.reboot + "; fi\necho " + x.state + "\nexit 1\n"
		if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := restart(); (err == nil) != x.ok {
			t.Errorf("%s, %s: %v", x.reboot, x.state, err)
		}
	}
}
