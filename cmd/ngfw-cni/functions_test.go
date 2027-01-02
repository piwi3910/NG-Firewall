package main

import (
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestFreeFunction(t *testing.T) {
	sys = t.TempDir()
	defer func() { sys = "/sys" }()
	pf := filepath.Join(sys, "devices/0000:01:00.0")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// The first is in a container, so its interface is not here.
	must(os.MkdirAll(filepath.Join(sys, "devices/0000:01:10.0/net"), 0o755))
	must(os.MkdirAll(filepath.Join(sys, "devices/0000:01:10.1/net/eth7"), 0o755))
	must(os.MkdirAll(pf, 0o755))
	must(os.MkdirAll(filepath.Join(sys, "class/net/sfp"), 0o755))
	must(os.Symlink(pf, filepath.Join(sys, "class/net/sfp/device")))
	must(os.Symlink("../0000:01:10.0", filepath.Join(pf, "virtfn0")))
	must(os.Symlink("../0000:01:10.1", filepath.Join(pf, "virtfn1")))
	number := func(n string) { must(os.WriteFile(filepath.Join(pf, "sriov_numvfs"), []byte(n+"\n"), 0o644)) }

	number("2")
	n, at, err := free(render.Function{Port: "sfp", Of: 2})
	if err != nil || n != 1 || filepath.Base(at) != "0000:01:10.1" || interfaceOf(at) != "eth7" {
		t.Errorf("got %d %s %v", n, at, err)
	}
	// The control service has not set the new number yet.
	if _, _, err := free(render.Function{Port: "sfp", Of: 4}); err == nil {
		t.Error("took one that goes away")
	}
	must(os.RemoveAll(filepath.Join(sys, "devices/0000:01:10.1/net/eth7")))
	if _, _, err := free(render.Function{Port: "sfp", Of: 2}); err == nil {
		t.Error("took one of another container")
	}
}

func TestFunctionsIn(t *testing.T) {
	got := functionsIn([]byte(`[{"ifname":"lo"},{"ifname":"eth0","link_type":"ether"},{"ifname":"lan","parentbus":"pci","parentdev":"0000:01:10.1"}]`))
	if !maps.Equal(got, map[string]string{"lan": "vf000001101"}) {
		t.Errorf("got %v", got)
	}
}
