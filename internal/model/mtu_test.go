package model

import (
	"maps"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestWhatCarriesLargePacketsHasRoomForThem(t *testing.T) {
	on := func(name string, kind api.InterfaceType, parent string, mtu int, members ...string) api.Interface {
		i := api.Interface{Name: name, Type: kind}
		if parent != "" {
			i.Parent = &parent
		}
		if mtu > 0 {
			i.Mtu = &mtu
		}
		if members != nil {
			i.Members = &members
		}
		return i
	}
	const port, vlan, bridge, bond, pppoe = api.InterfaceTypeEthernet, api.InterfaceTypeVlan, api.InterfaceTypeBridge, api.InterfaceTypeBond, api.InterfaceTypePppoe
	for name, x := range map[string]struct {
		in   []api.Interface
		want map[string]int
	}{
		"nothing set": {[]api.Interface{on("a", port, "", 0), on("v", vlan, "a", 0)}, map[string]int{}},
		"a VLAN raises its port, and others on it stay": {
			[]api.Interface{on("a", port, "", 0), on("v", vlan, "a", 9000), on("w", vlan, "a", 0)}, map[string]int{"a": 9000, "v": 9000, "w": 1500}},
		"a VLAN is like its port": {
			[]api.Interface{on("w", vlan, "v", 0), on("v", vlan, "a", 0), on("a", port, "", 9000)}, map[string]int{"a": 9000, "v": 9000, "w": 9000}},
		"a VLAN on a bridge of a bond": {
			[]api.Interface{on("v", vlan, "br", 9000), on("br", bridge, "", 0, "bo"), on("bo", bond, "", 0, "a", "b"), on("a", port, "", 0), on("b", port, "", 2000)},
			map[string]int{"v": 9000, "br": 9000, "bo": 9000, "a": 9000, "b": 9000}},
		"PPPoE needs room for its header": {
			[]api.Interface{on("dsl", pppoe, "v", 1500), on("v", vlan, "a", 0), on("a", port, "", 0)}, map[string]int{"dsl": 1500, "v": 1508, "a": 1508}},
		"small PPPoE changes nothing": {
			[]api.Interface{on("dsl", pppoe, "a", 1480), on("a", port, "", 0)}, map[string]int{"dsl": 1480}},
		"a tunnel in a bridge stays as it is": {
			[]api.Interface{on("br", bridge, "", 9000, "x", "a"), on("x", api.InterfaceTypeVxlan, "", 0), on("a", port, "", 0)}, map[string]int{"br": 9000, "a": 9000}},
	} {
		if got := MTUs(Config{Interfaces: x.in}); !maps.Equal(got, x.want) {
			t.Errorf("%s: %v, want %v", name, got, x.want)
		}
	}
}
