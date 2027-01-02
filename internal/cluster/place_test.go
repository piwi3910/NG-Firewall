package cluster

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

var key = strings.Repeat("a", 43)

// clustered is a firewall with a cable on c0 and a guest network.
func clustered() model.Config {
	c := engine.FirstConfig([]string{"a0", "b0", "c0"})
	c.Interfaces[0].Mode, c.Interfaces[0].Addresses = api.InterfaceModeStatic, &[]string{"203.0.113.2/24", "203.0.113.3/24"}
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "guest", Type: api.InterfaceTypeVlan, Parent: model.Ptr("b0"), VlanId: model.Ptr(20), Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.20.1/24", "2001:db8:20::1/64"}})
	c.Zones = append(c.Zones, api.Zone{Name: "guest", Interfaces: []string{"guest"}})
	c.Policies = append(c.Policies, api.Policy{Name: "guests", From: "guest", To: "outside", Action: api.PolicyActionAllow})
	c.Routes = []api.Route{{Destination: "0.0.0.0/0", Gateway: "203.0.113.1"}, {Destination: "10.0.0.0/8", Gateway: "192.168.20.9"}}
	c.Cluster = &api.Cluster{Link: model.Ptr("c0"), Secret: model.Ptr(strings.Repeat("s", 26)), Members: &[]api.ClusterMember{
		{Name: "one", Key: &key},
		{Name: "two", Key: model.Ptr(strings.Repeat("b", 43)), Interfaces: &[]string{"guest"}, Addresses: &[]string{"203.0.113.3/24"}},
	}}
	return c
}

func plan(t *testing.T, c model.Config) render.ClusterPlan {
	t.Helper()
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	var p render.ClusterPlan
	f := filepath.Join(t.TempDir(), "plan")
	r := render.Render(c, objects.Contents{})
	if err := os.WriteFile(f, []byte(r.Files[render.ClusterFile].Content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.ReadJSON(f, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func has(t *testing.T, p placement, want ...string) {
	t.Helper()
	all := strings.Join(commands(placement{}, p), "\n")
	for _, w := range want {
		if no, ok := strings.CutPrefix(w, "not "); ok == strings.Contains(all, no) {
			t.Errorf("%s in\n%s", w, all)
		}
	}
}

func TestPlace(t *testing.T) {
	p := plan(t, clustered())
	if !p.Failback || strings.Join(p.Members[0].Ports, " ") != "a0 b0" || strings.Join(p.Members[1].Ports, " ") != "a0 b0" {
		t.Errorf("%+v", p)
	}
	one := place(p, 0, []bool{true, false}, 1)
	has(t, one, "addr replace 203.0.113.2/24 brd + dev a0", "not 203.0.113.3/24", "not addr replace 192.168.20.1",
		"route replace 0.0.0.0/0 via 203.0.113.1 dev a0 proto 77",
		"route replace 192.168.20.0/24 via inet6 fe80::77:2 dev ngc4 src 169.254.77.1 proto 77",
		"route replace 2001:db8:20::/64 via fe80::77:2 dev ngc4 src fd6e:6766:77::1 proto 77",
		"route replace 10.0.0.0/8 via inet6 fe80::77:2 dev ngc4")
	two := place(p, 1, []bool{false, true}, 0)
	has(t, two, "addr replace 203.0.113.3/24 brd + dev a0", "addr replace 192.168.20.1/24", "nodad",
		"route replace 0.0.0.0/0 via 203.0.113.1 dev a0", "10.0.0.0/8 via 192.168.20.9 dev guest",
		"192.168.1.0/24 via inet6 fe80::77:1 dev ngc2 src 169.254.77.2", "not 203.0.113.0/24 via")
	if got := strings.Join(two.serves, " "); got != "203.0.113.3/24 guest" {
		t.Error(got)
	}
	has(t, place(p, 1, []bool{true, true}, -1), "203.0.113.2/24", "192.168.1.1/24", "not ngc")
	has(t, place(p, 1, []bool{false, false}, 0), "not addr", "0.0.0.0/0 via inet6 fe80::77:1 dev ngc1")
	// Taking over: routes over the cable go before the address comes.
	cmds := strings.Join(commands(one, place(p, 0, []bool{true, true}, -1)), "\n")
	if a, b := strings.Index(cmds, "route del 192.168.20.0/24"), strings.Index(cmds, "addr replace 192.168.20.1"); a < 0 || b < a {
		t.Error(cmds)
	}
}

func TestProviderRoutesGoOverTheCable(t *testing.T) {
	c := clustered()
	c.Interfaces[0].Mode, c.Interfaces[0].Addresses, c.Routes = api.InterfaceModeDhcp, nil, nil
	(*c.Cluster.Members)[1].Addresses, (*c.Cluster.Members)[1].Interfaces = nil, nil
	p := plan(t, c)
	if p.Failback {
		t.Error("active/backup takes work back")
	}
	has(t, place(p, 0, []bool{true, true}, -1), "not 0.0.0.0/0")
	has(t, place(p, 1, []bool{false, false}, 0), "0.0.0.0/0 metric 200001 via inet6 fe80::77:1 dev ngc1", "route replace ::/0 metric")
}

func TestBeats(t *testing.T) {
	b := seal(beat{Key: "k", Number: 7}, "secret")
	if got, err := unseal(b, "secret"); err != nil || got.Number != 7 {
		t.Error(got, err)
	}
	b[len(b)-3]++
	if _, err := unseal(b, "secret"); err == nil {
		t.Error("a changed message counts")
	}
	if _, err := unseal(seal(beat{}, "other"), "secret"); err == nil {
		t.Error("a message of another cluster counts")
	}
}

// ear is an agent that hears messages without a network.
func ear(p render.ClusterPlan) *Agent {
	a := &Agent{plan: p, self: 0, holds: make([]bool, 2), run: "mine", conntrak: &tracker{}}
	a.id = &peer.Identity{Fingerprint: key}
	a.other.old = map[string]bool{}
	return a
}

func TestRecordedBeatsDoNotCount(t *testing.T) {
	p := plan(t, clustered())
	a := ear(p)
	other := p.Members[1].Key
	send := func(run, heard string, n uint64, members ...string) {
		a.hear(packet{seal(beat{Key: other, Run: run, Heard: heard, Number: n, Members: members, View: v("--", 0, 0)}, p.Secret), time.Now()})
	}
	send("r1", "", 1, key, other)
	if a.alive() || a.other.run != "r1" {
		t.Fatal("a member that does not hear us counts as alive")
	}
	send("r1", "mine", 2, key, other)
	if !a.alive() {
		t.Fatal("not alive")
	}
	send("r2", "mine", 1, key, other) // it started again
	send("r2", "mine", 2, key, other)
	at := a.other.last
	send("r1", "mine", 900, key, other)
	send("r2", "mine", 2, key, other)
	if a.other.run != "r2" || a.other.last != at {
		t.Error("a recorded message counts")
	}
	send("r2", "mine", 3, other)
	if !a.removed {
		t.Error("does not notice that it was removed")
	}
}

func TestConntrackdConfig(t *testing.T) {
	c := trackerConfig("/run/kvguard", 1)
	for _, w := range []string{"IPv4_address 169.254.77.2\n", "IPv4_Destination_Address 169.254.77.1\n", "Interface kvguard-link\n", "Path /run/kvguard/conntrackd.ctl\n", "IPv4_address 169.254.77.0/30\n"} {
		if !strings.Contains(c, w) {
			t.Errorf("%q is not in\n%s", w, c)
		}
	}
}

func TestWaysOfPolicyRoutesAndTunnels(t *testing.T) {
	c := clustered()
	c.Interfaces = append(c.Interfaces,
		api.Interface{Name: "wg0", Type: api.InterfaceTypeWireguard, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.8.0.1/24"}, Wireguard: &api.WireguardSettings{
			PrivateKey: model.Ptr("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="), ListenPort: model.Ptr(51820),
			Peers: &[]api.WireguardPeer{{Name: "site", PublicKey: "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", Networks: &[]string{"10.9.0.0/16"}}}}},
		api.Interface{Name: "line2", Type: api.InterfaceTypeVlan, Parent: model.Ptr("a0"), VlanId: model.Ptr(7), Mode: api.InterfaceModeDhcp},
		api.Interface{Name: "red", Type: api.InterfaceTypeVlan, Parent: model.Ptr("b0"), VlanId: model.Ptr(8), Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.20.1/24"}})
	c.Vrfs = &[]api.Vrf{{Name: "apart", Interfaces: []string{"red"}, Routes: &[]api.Route{{Destination: "0.0.0.0/0", Gateway: "192.168.20.7"}}}}
	c.PolicyRoutes = &[]api.PolicyRoute{{Name: "by-gateway", From: "guest", Gateway: model.Ptr("203.0.113.9")}, {Name: "by-line", From: "inside", Interface: model.Ptr("line2")}}
	p := plan(t, c)
	table := func(way string) string {
		for n, w := range render.PathTables(c) {
			if w == way {
				return fmt.Sprint(" table ", n, " ")
			}
		}
		t.Fatal(way)
		return ""
	}
	vrf := fmt.Sprint(" table ", model.VrfTable("apart"), " ")
	has(t, place(p, 0, []bool{true, true}, -1), "0.0.0.0/0"+table("203.0.113.9")+"via 203.0.113.9 dev a0", "not"+table("line2"),
		"route replace 10.9.0.0/16 dev wg0 proto", "0.0.0.0/0"+vrf+"via 192.168.20.7 dev red")
	// The first member has it all but the guest network.
	two := place(p, 1, []bool{false, true}, 0)
	has(t, two, "0.0.0.0/0"+table("line2")+"via inet6 fe80::77:1 dev ngc6", "::/0"+table("line2")+"via fe80::77:1 dev ngc6",
		"10.9.0.0/16 via inet6 fe80::77:1 dev ngc5", "10.8.0.0/24 via inet6", "not"+vrf, "not ngc7")
	// What networkd does is only what a provider decides.
	r := render.Render(c, objects.Contents{})
	a0, line2 := r.Files[render.NetworkDir+"/"+render.FilePrefix+"a0.network"].Content, r.Files[render.NetworkDir+"/"+render.FilePrefix+"line2.network"].Content
	if strings.Contains(a0, "[Route]") || !strings.Contains(a0, "[RoutingPolicyRule]") || !strings.Contains(line2, "Gateway=_dhcp4") {
		t.Errorf("%s\n%s", a0, line2)
	}
	if rules := r.Ruleset(nil); strings.Count(rules, `ct direction original iifname "ngc6" meta nfproto ipv`) != 2 {
		t.Errorf("packets from the other member get no way out:\n%s", rules)
	}
	x := model.Clone(c)
	(*x.Cluster.Members)[1].Interfaces = &[]string{"guest", "red"}
	x.Routing = &api.Routing{RouterId: model.Ptr("192.0.2.1"), Ospf: &api.Ospf{Interfaces: &[]api.OspfInterface{{Interface: "b0"}}}}
	if ps := model.Validate(x); len(ps) != 2 || !strings.Contains(ps[0].Message+ps[1].Message, "VRF apart") || !strings.Contains(ps[0].Message+ps[1].Message, "routing protocol") {
		t.Errorf("%+v", ps)
	}
}

func TestSdwanBelongsToOneMember(t *testing.T) {
	mine, theirs := model.NewWireguardKey(), model.WireguardPublic(model.NewWireguardKey())
	c := clustered()
	c.Sdwan = &api.Sdwan{Name: model.Ptr("here"), PrivateKey: &mine, Zone: model.Ptr("guest"), DefaultLines: &[]string{"fiber"},
		Lines: &[]api.SdwanLine{{Name: "fiber", Interface: "a0", Gateway: model.Ptr("203.0.113.1"), Number: model.Ptr(1)}},
		Sites: &[]api.SdwanSite{
			{Name: "here", PublicKey: model.Ptr(model.WireguardPublic(mine)), Direct: model.Ptr(true), Lines: &[]api.SdwanSiteLine{{Number: "1"}}},
			{Name: "there", PublicKey: &theirs, Direct: model.Ptr(true), Networks: &[]string{"10.9.0.0/24"}, Lines: &[]api.SdwanSiteLine{{Number: "1", Address: model.Ptr("198.51.100.1")}}},
		}}
	if ps := model.Validate(c); len(ps) != 1 || !strings.Contains(ps[0].Message, "With SD-WAN, one member does all the work") {
		t.Fatal(ps)
	}
	(*c.Cluster.Members)[1].Interfaces, (*c.Cluster.Members)[1].Addresses = nil, nil
	p := plan(t, c)
	line := p.Ifaces[0].Via
	has(t, place(p, 0, []bool{true, true}, -1), "addr replace "+model.Overlay(c)[0].Address.String()+"/128 dev sdw0-1-1", "dev sdw0-1-1 proto", "not metric 100000")
	has(t, place(p, 1, []bool{false, false}, 0), "not addr replace", "not dev sdw0-1-1", fmt.Sprintf("0.0.0.0/0 metric 100000 via inet6 fe80::77:1 dev ngc%d", line))
}

func TestPolicyRouteOverMobile(t *testing.T) {
	c := clustered()
	(*c.Cluster.Members)[1].Interfaces, (*c.Cluster.Members)[1].Addresses = nil, nil
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "wwan0", Type: api.InterfaceTypeMobile, Mode: api.InterfaceModeNone, Mobile: &api.MobileSettings{Apn: model.Ptr("internet")}})
	c.Zones[0].Interfaces = append(c.Zones[0].Interfaces, "wwan0")
	c.PolicyRoutes = &[]api.PolicyRoute{{Name: "backup", From: "inside", Interface: model.Ptr("wwan0")}}
	table := ""
	for n := range render.PathTables(c) {
		table = fmt.Sprint(" table ", n, " ")
	}
	p := plan(t, c)
	has(t, place(p, 1, []bool{false, false}, 0), "0.0.0.0/0"+table+"via inet6 fe80::77:1 dev ngc5", "not ::/0"+table)
	has(t, place(p, 0, []bool{true, true}, -1), "not"+table) // comes with the connection
}
