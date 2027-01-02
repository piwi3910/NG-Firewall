package render

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestInterfaceThatIsOff(t *testing.T) {
	c := home()
	render := func() (Rendered, func(string) string) {
		r := Render(c, objects.Contents{})
		return r, func(name string) string { return r.Files[NetworkDir+"/10-kvguard-"+name+".network"].Content }
	}
	on, network := render()
	lan := network("lan")
	if strings.Contains(lan, "always-down") || !strings.Contains(network("eth1"), "Bond=lan") {
		t.Fatal("what is on is not rendered as such")
	}
	for i := range c.Interfaces {
		switch c.Interfaces[i].Name {
		case "eth0", "eth1", "lan":
			c.Interfaces[i].Disabled = model.Ptr(true)
		}
	}
	off, network := render()
	for _, name := range []string{"eth0", "eth1", "lan", "iot"} {
		n := network(name)
		if !strings.Contains(n, "ActivationPolicy=always-down") || strings.Contains(n, "Address=") {
			t.Errorf("%s is not down:\n%s", name, n)
		}
	}
	// Without it, networkd would delete the VLAN, and everything that names it.
	if !strings.Contains(network("lan"), "VLAN=iot") {
		t.Error("the VLAN is gone")
	}
	// networkd would never put a port back that left.
	if !strings.Contains(network("eth1"), "Bond=lan") {
		t.Error("the port left the bond")
	}
	// The line on the port no longer dials.
	dials := func(r Rendered) bool {
		return slices.ContainsFunc(r.Units, func(u Unit) bool { return strings.Contains(u.Name, "pppoe") })
	}
	if !dials(on) || dials(off) {
		t.Errorf("starts %v, and %v when it is off", on.Units, off.Units)
	}
}

// Writes the files for test/watchdog/off.sh, which gives them to systemd-networkd.
func TestInterfaceOffLive(t *testing.T) {
	dir := os.Getenv("KVGUARD_OFF_DIR")
	if dir == "" {
		t.Skip("needs KVGUARD_OFF_DIR")
	}
	static, none := api.InterfaceModeStatic, api.InterfaceModeNone
	c := model.Config{
		Interfaces: []api.Interface{
			{Name: "lan0", Type: api.InterfaceTypeEthernet, Mode: static, Addresses: &[]string{"10.1.0.1/24"}},
			{Name: "guest", Type: api.InterfaceTypeVlan, Mode: static, Parent: model.Ptr("lan0"), VlanId: model.Ptr(20), Addresses: &[]string{"10.2.0.1/24"}},
			{Name: "bond1", Type: api.InterfaceTypeEthernet, Mode: none},
			{Name: "bond2", Type: api.InterfaceTypeEthernet, Mode: none},
			{Name: "lacp", Type: api.InterfaceTypeBond, Mode: none, Members: &[]string{"bond1", "bond2"}},
			{Name: "port", Type: api.InterfaceTypeEthernet, Mode: none},
			{Name: "br0", Type: api.InterfaceTypeBridge, Mode: none, Members: &[]string{"port"}},
		},
		Routes: []api.Route{{Destination: "10.9.0.0/16", Gateway: "10.1.0.254"}},
	}
	for i := range c.Interfaces {
		if slices.Contains(strings.Fields(os.Getenv("KVGUARD_OFF")), c.Interfaces[i].Name) {
			c.Interfaces[i].Disabled = model.Ptr(true)
		}
	}
	model.Normalize(&c)
	for path, f := range Render(c, objects.Contents{}).Files {
		if filepath.Dir(path) == NetworkDir {
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(path)), []byte(f.Content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}
