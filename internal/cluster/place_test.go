package cluster

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
	"github.com/piwi3910/NG-Firewall/internal/peer"
	"github.com/piwi3910/NG-Firewall/internal/render"
	"github.com/piwi3910/NG-Firewall/internal/store"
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
	c := trackerConfig("/run/ngfw", 1)
	for _, w := range []string{"IPv4_address 169.254.77.2\n", "IPv4_Destination_Address 169.254.77.1\n", "Interface ngfw-link\n", "Path /run/ngfw/conntrackd.ctl\n", "IPv4_address 169.254.77.0/30\n"} {
		if !strings.Contains(c, w) {
			t.Errorf("%q is not in\n%s", w, c)
		}
	}
}
