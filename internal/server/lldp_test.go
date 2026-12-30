package server

import (
	"slices"
	"testing"
)

func TestLinkNeighbors(t *testing.T) {
	l, err := linkNeighbors([]byte(`{"Neighbors":[{"InterfaceIndex":3,"InterfaceName":"eth1","Neighbors":[{"ChassisID":"00:11:22:33:44:55",
		"RawChassisID":[4,0],"PortID":"ge-0/0/7","PortDescription":"Office","SystemName":"switch1","SystemDescription":"Switch 48","EnabledCapabilities":20,"VlanID":1}]}]}`))
	if err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	if n := l[0]; n.Interface != "eth1" || *n.System != "switch1" || *n.Port != "ge-0/0/7" || *n.Address != "00:11:22:33:44:55" || !slices.Equal(*n.Kinds, []string{"bridge", "router"}) {
		t.Errorf("%+v", n)
	}
	if l, err := linkNeighbors([]byte(`{"Neighbors":[]}`)); err != nil || l == nil || len(l) > 0 {
		t.Error(l, err)
	}
}
