package update

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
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
	for name, text := range map[string]string{"Packages": "Package: ngfw\n", "ngfw_1%3a2.0~rc1_amd64.deb": "the package"} {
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
	for name, x := range bad {
		if _, err := Unpack(bytes.NewReader(x.file), x.keys, t.TempDir(), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGrubEnvironment(t *testing.T) {
	b, err := grubEnv{envGood: "@rootfs", envTrial: "@2.0-1", envTried: ""}.bytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 1024 || !bytes.HasPrefix(b, []byte("# GRUB Environment Block\ngood=@rootfs\ntrial=@2.0-1\n####")) {
		t.Errorf("%d bytes: %q", len(b), b)
	}
	// As GRUB writes it.
	e := parseEnv([]byte("# GRUB Environment Block\ngood=@rootfs\ntrial=@2.0-1\ntried=1\n" + strings.Repeat("#", 900)))
	if len(e) != 3 || e[envTried] != "1" || e[envTrial] != "@2.0-1" {
		t.Errorf("read %v", e)
	}
}

func TestMoveRoot(t *testing.T) {
	const fstab = "# / was on /dev/vda3\nUUID=ab-cd /               btrfs   defaults,subvol=@rootfs 0       0\nUUID=ab-cd /var/log btrfs defaults,subvol=@log 0 0\n"
	got := moveRoot(fstab, "@2.0-1")
	if !strings.Contains(got, "defaults,subvol=@2.0-1 0") || !strings.Contains(got, "subvol=@log") || !strings.HasPrefix(got, "# / was") {
		t.Error(got)
	}
	if rootID(got) != "ab-cd" {
		t.Error("the file system is not found")
	}
	if got := moveRoot("UUID=x / btrfs defaults 0 0\n", "@a"); got != "UUID=x / btrfs defaults,subvol=@a 0 0\n" {
		t.Error(got)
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
	before := Before{Interfaces: []string{"lan", "wan"}, Modules: []string{"platform"}, Failed: []string{"ngfw-old.service"}}
	for _, x := range []struct {
		now  Before
		want string
	}{
		{before, ""},
		{Before{Interfaces: []string{"wan", "lan", "new"}, Modules: []string{"ips", "platform"}}, ""},
		{Before{Interfaces: []string{"lan"}, Modules: before.Modules}, "No connection or address on wan"},
		{Before{Interfaces: before.Interfaces}, "Modules do not run: platform"},
		{Before{Interfaces: before.Interfaces, Modules: before.Modules, Failed: []string{"ngfw-old.service", "frr.service"}}, "Services do not run: frr.service"},
		{Before{Interfaces: before.Interfaces, Modules: before.Modules, Fault: true}, "The configuration could not be applied"},
	} {
		if got := compare(before, x.now); got != x.want {
			t.Errorf("%+v: %q, want %q", x.now, got, x.want)
		}
	}
}

func TestBrokenUnits(t *testing.T) {
	got := brokenUnits(`ngfwd.service loaded active running NG Firewall control service
ngfw-proxy.service loaded activating auto-restart Proxy
frr.service loaded failed failed FRRouting
ngfw-platform.service loaded failed failed Kubernetes
apt-daily.service loaded failed failed Daily
`)
	if !slices.Equal(got, []string{"ngfw-proxy.service", "frr.service"}) {
		t.Error(got)
	}
}
