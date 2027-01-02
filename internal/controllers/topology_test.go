package controllers

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// drawn writes a map as lines: what, where it hangs, and what hangs there.
func drawn(nodes []Node) []string {
	var out []string
	name := map[string]string{}
	for _, n := range nodes {
		name[n.ID] = n.Name
		how := "-"
		if n.Wireless {
			how = "~"
		}
		if !n.Sure {
			how = "?"
		}
		var ds []string
		for _, d := range n.Devices {
			ds = append(ds, d[len(d)-2:])
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s:%s%s%s%s%s %s", or(name[n.Above], n.Root), n.AbovePort, how, n.Port, ">", n.Name, strings.Join(ds, ","))))
	}
	return out
}

func id(n int) string { return fmt.Sprintf("02:00:00:00:00:%02x", n) }

func TestTopologyUnifi(t *testing.T) {
	const gw, a, b, ap, mesh = 1, 2, 3, 4, 5
	eq := func(n int, name string, above int, abovePort, port string) Equipment {
		e := Equipment{MAC: id(n), Name: name, Up: true, AbovePort: abovePort, Port: port, Kind: api.ControllerEquipmentKindSwitch}
		if above > 0 {
			e.Above = id(above)
		}
		return e
	}
	m := eq(mesh, "mesh", ap, "", "")
	m.Wireless = true
	f := Named{"home", Facts{
		// The controller sees everything below its own gateway.
		Equipment: []Equipment{eq(gw, "gateway", 0, "", ""), eq(a, "A", gw, "1", "9"), eq(b, "B", a, "8", "1"), eq(ap, "ap", b, "2", "1"), m},
		Clients: []Client{
			{MAC: fwMAC, Equipment: id(a), Port: "5"}, {MAC: id(0x11), Equipment: id(a), Port: "6"}, {MAC: id(0x12), Equipment: id(mesh), Wifi: "Home"},
			// Two behind a switch that only LLDP knows, and one that speaks LLDP itself.
			{MAC: id(0x13), Equipment: id(b), Port: "3"}, {MAC: id(0x14), Equipment: id(b), Port: "3"}, {MAC: id(0x15), Equipment: id(b), Port: "4"},
		},
		Neighbours: []Neighbour{{Equipment: id(b), Port: "1", MAC: id(a), FarPort: "Port 8"}, {Equipment: id(b), Port: "3", MAC: id(0x20), Name: "desk"}, {Equipment: id(b), Port: "4", MAC: id(0x15), Name: "nas"}},
	}}
	roots := []Root{{Port: "enp3s0", MACs: []string{fwMAC}}}
	same(t, "map", drawn(Topology([]Named{f}, roots, "fw")), []string{
		"enp3s0:-5>A 11", "A:9-1>gateway", "A:8-1>B 15", "B:2-1>ap", "B:3->desk 13,14", "ap:~>mesh 12",
	})
	// Without the firewall at a port, only the address tells where it belongs.
	f.Clients = nil
	f.Equipment[0].Address = "192.0.2.9"
	roots[0].Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	got := drawn(Topology([]Named{f}, roots, "fw"))
	if got[0] != "enp3s0:?>gateway" || len(got) != 5 {
		t.Errorf("%q", got)
	}
}

// Switches by themselves only know which device is at which port.
func TestTopologyFromPorts(t *testing.T) {
	sw := func(n int, name string, at map[string][]int) Named {
		f := Facts{Equipment: []Equipment{{MAC: id(n), Name: name, Up: true}}}
		for _, p := range []string{"1", "2", "3"} {
			for _, d := range at[p] {
				f.Clients = append(f.Clients, Client{MAC: id(d), Equipment: id(n), Port: p})
			}
		}
		return Named{name, f}
	}
	const fw, a, b, c = 1, 2, 3, 4
	all := []Named{
		sw(a, "A", map[string][]int{"1": {fw}, "2": {b, c, 0x21, 0x22}, "3": {0x11}}),
		sw(b, "B", map[string][]int{"1": {fw, a, 0x11}, "2": {c, 0x22}, "3": {0x21}}),
		sw(c, "C", map[string][]int{"1": {fw, a, b, 0x11, 0x21}, "2": {0x22}}),
	}
	want := []string{"lan:-1>A 11", "A:2-1>B 21", "B:2-1>C 22"}
	roots := []Root{{Port: "wan", MACs: []string{"02:00:00:00:00:ee"}}, {Port: "lan", MACs: []string{id(fw)}}}
	same(t, "map", drawn(Topology(all, roots, "fw")), want)
	slices.Reverse(all)
	same(t, "in another order", drawn(Topology(all, roots, "fw")), want)
	// The firewall tells its name through LLDP, and is no switch of its own.
	all[0].Neighbours = []Neighbour{{Equipment: id(c), Port: "3", Name: "fw", FarPort: "lan", Kind: api.ControllerEquipmentKindGateway}}
	if got := drawn(Topology(all, roots, "fw")); len(got) != 3 || got[0] != "lan:-3>C 22" {
		t.Errorf("%q", got)
	}
}

func TestTopologyOnlyLldp(t *testing.T) {
	roots := []Root{{Port: "eth1", Neighbours: []Neighbour{{MAC: id(7), Name: "closet", FarPort: "port7", Kind: api.ControllerEquipmentKindSwitch}, {MAC: id(8), Name: "desk"}}}}
	same(t, "map", drawn(Topology(nil, roots, "fw")), []string{"eth1:-port7>closet"})
	for s, want := range map[string]api.ControllerEquipmentKind{"bridge router": "switch", "bridge, wlan-ap, router": "access-point", "openconfig-lldp-types:MAC_BRIDGE": "switch", "station": "", "telephone bridge": "", "router": "gateway"} {
		if got := kindOf(s); got != want {
			t.Errorf("%s is %q", s, got)
		}
	}
}
