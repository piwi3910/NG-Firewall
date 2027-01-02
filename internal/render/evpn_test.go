package render_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const evpnBase = `
interface eth4 type ethernet mode none
interface vx type vxlan mode none tunnel evpn local 10.0.12.1 id 100
interface office type bridge mode static address 10.50.0.1/24 member eth4 member vx
interface sites type vxlan mode none tunnel evpn local 10.0.12.1 id 4000 far-end partners route-target 65001:7
vrf red interface eth3 interface sites
vrf red routing bgp as 65001 redistribute connected
routing bgp as 65001 neighbor 10.0.12.2 as 65001 evpn route-reflector-client
routing bgp neighbor 10.0.12.3 as 65003
`

func TestEvpn(t *testing.T) {
	r := result(t, evpnBase, "10.66.0.0/16")
	has(t, network(r, "vx.netdev"), "Kind=vxlan", "VNI=100", "Local=10.0.12.1", "MacLearning=no")
	lacks(t, network(r, "vx.netdev"), "Remote=")
	has(t, network(r, "vx.network"), "Bridge=office", "MTUBytes=1450", "[Bridge]\nLearning=no\nNeighborSuppression=yes")
	has(t, network(r, "sites.netdev"), "Name=sites\nKind=bridge")
	has(t, network(r, "sites.network"), "VRF=red", "MTUBytes=1450")
	lacks(t, network(r, "sites.network"), "[Bridge]")
	has(t, network(r, "evpn-4000.netdev"), "Name=evpn-4000\nKind=vxlan", "VNI=4000")
	has(t, network(r, "evpn-4000.network"), "Bridge=sites", "Learning=no", "MTUBytes=1450")
	f := r.Files[render.FrrFile].Content
	has(t, f, "vrf red\n vni 4000\nexit-vrf\nrouter bgp 65001 vrf red",
		" address-family l2vpn evpn\n  neighbor 10.0.12.2 activate\n  neighbor 10.0.12.2 route-reflector-client\n  advertise-all-vni\n  advertise-svi-ip\n exit-address-family",
		"  advertise ipv4 unicast\n  advertise ipv6 unicast\n  route-target import 65001:7\n  route-target export 65001:7\n")
	lacks(t, f, "neighbor 10.0.12.3 activate\n  advertise")
	has(t, r.Ruleset(nil), "ip saddr 10.0.12.2 ip daddr 10.0.12.1 udp dport 4789 accept", "ip saddr @a4_partners ip daddr 10.0.12.1 udp dport 4789 accept", "set a4_partners")
}

// The tunnel is smaller when what carries it is.
func TestEvpnOverVpn(t *testing.T) {
	r := result(t, evpnBase+`
interface wg type wireguard mode static address 10.9.0.1/24 wireguard private-key AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
interface sites tunnel local 10.9.0.1
`)
	has(t, network(r, "evpn-4000.network"), "MTUBytes=1370")
	has(t, network(r, "sites.network"), "MTUBytes=1370")
}

func TestEvpnProblems(t *testing.T) {
	for commands, want := range map[string]string{
		"interface vx tunnel remote 10.0.12.2":                                                                      "interfaces vx tunnel remote",
		"interface vx tunnel local 10.0.12.9":                                                                       "interfaces vx tunnel local",
		"interface vx tunnel local 198.18.0.2":                                                                      "interfaces vx tunnel local", // in the VRF
		"interface vx tunnel id 4000":                                                                               "interfaces sites tunnel id",
		"interface vx tunnel route-target 1:2:3":                                                                    "interfaces vx tunnel routeTarget",
		"interface vx tunnel route-target 70000:70000":                                                              "interfaces vx tunnel routeTarget",
		"interface vx mode static address 10.51.0.1/24":                                                             "interfaces vx mode",
		"interface x type vxlan mode none tunnel evpn local 10.0.12.1 id 5":                                         "interfaces x tunnel evpn",
		"interface x type vxlan mode none tunnel remote 10.0.12.2 id 100":                                           "interfaces vx tunnel id",
		"interface x type vxlan mode none tunnel remote 10.0.12.2 id 5 far-end partners":                            "interfaces x tunnel farEnds",
		"interface x type geneve mode none tunnel evpn remote 10.0.12.2 id 5":                                       "interfaces x tunnel evpn",
		"interface x type vxlan mode none tunnel remote 10.0.12.2 id 5\ninterface b type bridge mode none member x": "interfaces x tunnel evpn",
		"interface x type vxlan mode none tunnel evpn local 10.0.12.1 id 5\ninterface office member x":              "interfaces office members",
		"interface x type vxlan mode none tunnel evpn local 10.0.12.1 id 5\nvrf red interface x":                    "vrfs red interfaces",
		"interface x type vxlan mode none tunnel evpn local 10.0.12.1 id 5\nvrf blue interface x":                   "vrfs blue routing bgp as",
		"interface evpn-4000 type bridge mode none":                                                                 "interfaces evpn-4000",
		"vrf red routing bgp neighbor 198.18.0.9 as 65003 evpn":                                                     "vrfs red routing bgp neighbors 198.18.0.9 evpn",
	} {
		found := false
		var got []string
		for _, p := range model.Validate(config(t, evpnBase+commands)) {
			path := strings.Join(p.Path, " ")
			got = append(got, path+": "+p.Message)
			found = found || strings.Contains(path, want)
		}
		if !found {
			t.Errorf("%s\nshould be a problem at %q, got %q", commands, want, got)
		}
	}
}
