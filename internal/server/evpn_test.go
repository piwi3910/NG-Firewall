package server

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The JSON files come from two FRRouting 8.4 that talk to each other.
func TestEvpnStatus(t *testing.T) {
	yes := true
	vxlan := func(name string, id int) api.Interface {
		return api.Interface{Name: name, Type: api.InterfaceTypeVxlan, Tunnel: &api.Tunnel{Evpn: &yes, Id: &id}}
	}
	c := model.Config{
		Interfaces: []api.Interface{vxlan("vx", 100), {Name: "office", Type: api.InterfaceTypeBridge, Members: &[]string{"vx"}}, vxlan("sites", 4000), vxlan("new", 5000)},
		Vrfs:       &[]api.Vrf{{Name: "red", Interfaces: []string{"sites", "new"}}},
	}
	files := map[string]string{"show evpn vni detail json": "evpn", "show evpn mac vni all json": "evpn-mac",
		"show evpn arp-cache vni all json": "evpn-arp", "show evpn next-hops vni all json": "evpn-hops"}
	b, _ := json.Marshal(evpnStatus(c, func(command string) []byte {
		b, err := os.ReadFile("testdata/" + files[command] + ".json")
		if err != nil {
			t.Errorf("%s: %v", command, err)
		}
		return b
	}))
	const want = `{"devices":[{"addresses":["10.50.0.11"],"id":100,"mac":"12:a9:b3:6c:37:07"},{"addresses":[],"farEnd":"10.0.12.2","id":100,"mac":"2e:4e:12:d0:21:2f"}],` +
		`"networks":[{"bridge":"office","farEnds":["10.0.12.2"],"id":100,"interface":"vx","type":"bridged","up":true},` +
		`{"farEnds":["10.0.12.2"],"id":4000,"interface":"sites","type":"routed","up":true,"vrf":"red"},` +
		`{"farEnds":[],"id":5000,"interface":"new","type":"routed","up":false,"vrf":"red"}],"totalDevices":2}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
	// The form of FRRouting 10.3, which Debian 13 has.
	s := evpnStatus(c, func(command string) []byte {
		if command != "show evpn vni detail json" {
			return nil
		}
		b, _ := os.ReadFile("testdata/evpn-10.json")
		return b
	})
	if !slices.Equal(s.Networks[0].FarEnds, []string{"10.0.12.2", "198.18.0.1"}) {
		t.Errorf("FRRouting 10.3: %+v", s.Networks[0])
	}
	if s := evpnStatus(c, func(string) []byte { return nil }); len(s.Networks) != 3 || s.Networks[0].Up {
		t.Errorf("without FRRouting: %+v", s)
	}
}
