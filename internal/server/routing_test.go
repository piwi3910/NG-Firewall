package server

import (
	"os"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const ripStatus = `Routing Protocol is "rip"
  Default version control: send version 2, receive version 2 
    Interface        Send  Recv   Key-chain
    e0               2     2      
  Routing Information Sources:
    Gateway          BadPackets BadRoutes  Distance Last Update
    10.0.12.2                0         0       120   00:00:14
    10.0.12.3                0         0       120   00:03:14
  Distance: (default is 120)
`

// The JSON files come from two FRRouting 8.4 that talk to each other.
func TestNeighbors(t *testing.T) {
	yes := true
	c := model.Clone(model.Config{Routing: &api.Routing{
		Bgp: &api.Bgp{As: model.Ptr(65001), Neighbors: &[]api.BgpNeighbor{
			{Address: "10.0.12.2", As: 65002, Bfd: &yes}, {Address: "10.0.12.7", As: 65002}, {Address: "10.0.12.8", As: 65002, Disabled: &yes}}},
		Ospf: &api.Ospf{Ipv6: &yes, Interfaces: &[]api.OspfInterface{{Interface: "e0"}}},
		Isis: &api.Isis{Area: model.Ptr("49.0001"), Interfaces: &[]api.IsisInterface{{Interface: "e0"}}},
		Rip:  &api.Rip{Interfaces: &[]api.RipInterface{{Interface: "e0"}}},
	}})
	files := map[string]string{
		"show bgp vrf all neighbors json": "bgp", "show ip ospf vrf all neighbor json": "ospf", "show ipv6 ospf6 vrf all neighbor json": "ospf6",
		"show isis vrf all neighbor json": "isis", "show bfd peers json": "bfd",
	}
	got := neighbors(c, func(command string) []byte {
		if command == "show ip rip status" {
			return []byte(ripStatus)
		}
		b, err := os.ReadFile("testdata/" + files[command] + ".json")
		if err != nil {
			t.Errorf("%s: %v", command, err)
		}
		return b
	})
	type short struct {
		proto                   api.RoutingNeighborProtocol
		neighbor, iface, vrf    string
		state                   string
		up                      bool
		seconds, received, sent int
	}
	want := []short{
		{"bgp", "10.0.12.2", "", "", "established", true, 26, 0, 3},
		{"bgp", "10.0.12.7", "", "", "unknown", false, 0, 0, 0},
		{"ospf", "10.0.0.2", "e0", "", "full", true, 29, 0, 0},
		{"ospfv3", "10.0.0.2", "e0", "", "full", true, 15, 0, 0},
		{"isis", "virtme-ng", "e0", "", "up", true, 0, 0, 0},
		{"rip", "10.0.12.2", "", "", "active", true, 0, 0, 0},
		{"rip", "10.0.12.3", "", "", "silent", false, 0, 0, 0},
		{"bfd", "10.0.12.2", "", "", "up", true, 41, 0, 0},
		{"bfd", "fe80::cccf:18ff:feae:1a66", "e0", "", "up", true, 67, 0, 0},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d neighbors: %+v", len(got), got)
	}
	for i, n := range got {
		s := short{n.Protocol, n.Neighbor, model.Str(n.Interface), model.Str(n.Vrf), n.State, n.Up, 0, model.Int(n.Received), model.Int(n.Sent)}
		if n.UptimeSeconds != nil {
			s.seconds = int(*n.UptimeSeconds)
		}
		if s != want[i] {
			t.Errorf("got  %+v\nwant %+v", s, want[i])
		}
	}
	// Without an answer the configured neighbors still show.
	if got := neighbors(c, func(string) []byte { return nil }); len(got) != 2 || got[0].Up {
		t.Errorf("without FRRouting: %+v", got)
	}
}

// An address counts in whatever form somebody typed it.
func TestNeighborTypedDifferently(t *testing.T) {
	c := model.Config{Routing: &api.Routing{Bgp: &api.Bgp{As: model.Ptr(65001), Neighbors: &[]api.BgpNeighbor{{Address: "2001:DB8:0::2", As: 65002}}}}}
	got := neighbors(c, func(string) []byte {
		return []byte(`{"default":{"vrfId":0,"2001:db8::2":{"bgpState":"Established"}}}`)
	})
	if len(got) != 1 || !got[0].Up {
		t.Errorf("%+v", got)
	}
}
