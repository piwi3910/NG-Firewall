package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBootFiles(t *testing.T) {
	s, net, local := newServer(t)
	s.BootFiles = filepath.Join(t.TempDir(), "tftp")
	if got := local.do("GET", "/boot-files", "", "", 200); len(got["files"].([]any)) != 0 {
		t.Fatal(got)
	}
	local.do("PUT", "/boot-files?name=pxelinux.cfg/default", "", "menu", 204)
	local.do("PUT", "/boot-files?name=pxelinux.cfg/default", "", "menu 2", 204)
	for _, name := range []string{"../users.json", "/etc/passwd", "a/../../b", ".upload", "a%20b", "a/.hidden", "%00"} {
		local.do("PUT", "/boot-files?name="+name, "", "x", 422)
	}
	local.do("PUT", "/boot-files?name=empty", "", "", 422)
	local.do("PUT", "/boot-files?name=pxelinux.cfg", "", "x", 409)
	local.do("PUT", "/boot-files?name=pxelinux.cfg/default/x", "", "x", 409)
	if b, err := os.ReadFile(filepath.Join(s.BootFiles, "pxelinux.cfg/default")); string(b) != "menu 2" || err != nil {
		t.Error(string(b), err)
	}
	// A link that somebody put there leads nowhere else.
	if err := os.Symlink(t.TempDir(), filepath.Join(s.BootFiles, "out")); err != nil {
		t.Fatal(err)
	}
	local.do("PUT", "/boot-files?name=out/x", "", "x", 409)
	local.do("DELETE", "/boot-files?name=../x", "", "", 404)
	local.do("DELETE", "/boot-files?name=pxelinux.cfg/default", "", "", 204)
	if _, err := os.Stat(filepath.Join(s.BootFiles, "pxelinux.cfg")); !os.IsNotExist(err) {
		t.Error("the empty directory stayed")
	}
	net.do("PUT", "/boot-files?name=x", "", "x", 401)
	net.do("GET", "/boot-files", "", "", 401)
}
