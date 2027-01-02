package update

import (
	"os"
	"path/filepath"
	"testing"
)

// oldVersion is a system whose control service does not know uuids.
func oldVersion(t *testing.T) string {
	root := t.TempDir()
	put(t, filepath.Join(root, "usr/sbin/kvguardd"), "#!/bin/sh\n[ \"$1 $2\" = '-check -state' ] && ! grep -q uuid \"$3/ngfw.conf\"\n")
	return root
}

func put(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

func has(t *testing.T, name, want string) {
	t.Helper()
	if b, err := os.ReadFile(name); err != nil || string(b) != want {
		t.Errorf("%s has %q (%v), want %q", name, b, err, want)
	}
}

const (
	before = "zone lan\n"
	after  = "zone lan\n  uuid 1b4e28ba\n"
)

func TestSaveForTheOtherSystem(t *testing.T) {
	old, dir, saved := oldVersion(t), t.TempDir(), filepath.Join(t.TempDir(), "saved/b")
	conf := filepath.Join(dir, "ngfw.conf")
	put(t, filepath.Join(saved, "ngfw.conf"), "from when it was made\n")

	// It can still read what there is now, so it gets that.
	put(t, conf, before)
	if err := saveReadable(old, dir, saved); err != nil {
		t.Fatal(err)
	}
	has(t, filepath.Join(saved, "ngfw.conf"), before)

	// It cannot read what a newer version wrote, so its own copy stays.
	put(t, conf, after)
	if err := saveReadable(old, dir, saved); err != nil {
		t.Fatal(err)
	}
	has(t, filepath.Join(saved, "ngfw.conf"), before)
}

// Both an update that is undone live and a start of the other partition end here.
func TestTheOldVersionReadsItsConfiguration(t *testing.T) {
	old, dir, saved := oldVersion(t), t.TempDir(), t.TempDir()
	put(t, filepath.Join(saved, "ngfw.conf"), before)
	put(t, filepath.Join(dir, "boot/disk.json"), "{}")
	put(t, filepath.Join(dir, "ngfw.conf"), after)
	put(t, filepath.Join(dir, "desks.json"), "{}")
	if back, err := readableAt(old, dir, saved); !back || err != nil {
		t.Fatal(back, err)
	}
	has(t, filepath.Join(dir, "ngfw.conf"), before)
	has(t, filepath.Join(dir, "boot/disk.json"), "{}")
	if _, err := os.Stat(filepath.Join(dir, "desks.json")); !os.IsNotExist(err) {
		t.Error("a file of the newer version is still there")
	}

	// What it can read stays, with changes made since.
	put(t, filepath.Join(dir, "ngfw.conf"), "zone guests\n")
	if back, err := readableAt(old, dir, saved); back || err != nil {
		t.Fatal(back, err)
	}
	has(t, filepath.Join(dir, "ngfw.conf"), "zone guests\n")
}
