package catalog

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func policy(c model.Config, name string) *api.Policy {
	for _, p := range c.Policies {
		if p.Name == name {
			return &p
		}
	}
	return nil
}

func valid(t *testing.T, c model.Config) {
	t.Helper()
	if p := model.Validate(c); len(p) > 0 {
		t.Fatalf("%v", p)
	}
}

// What the page for machines and containers does: the whole configuration comes back
// without the entry.
func without(c model.Config, name string) model.Config {
	c = model.Clone(c)
	if l := slices.DeleteFunc(model.Machines(c), func(x api.VirtualMachine) bool { return x.Name == name }); len(l) > 0 {
		c.VirtualMachines = &l
	} else {
		c.VirtualMachines = nil
	}
	if l := slices.DeleteFunc(model.Containers(c), func(x api.Container) bool { return x.Name == name }); len(l) > 0 {
		c.Containers = &l
	} else {
		c.Containers = nil
	}
	return c
}

func TestDeletingTakesAllAlong(t *testing.T) {
	for _, app := range []string{"unifi-os", "debian", "unifi", "uptime-kuma"} {
		a, _ := Find(app)
		for where, r := range map[string]api.InstallRequest{
			"alone": {}, "port": {Interface: model.Ptr("eth1")}, "firewall": {FirewallAddress: model.Ptr(true)},
		} {
			if a.System != nil && r.FirewallAddress != nil {
				continue
			}
			t.Run(app+" "+where, func(t *testing.T) {
				c := engine.FirstConfig([]string{"eth0", "eth1"})
				before := model.Clone(c)
				q := request(a)
				q.Interface, q.FirewallAddress = r.Interface, r.FirewallAddress
				if a.Web != "" {
					q.Publish = &api.PublishRequest{HostName: "a.example.com", From: []string{"inside"}}
				}
				name := mustInstall(t, &c, app, q).Name
				// Somebody lets it out and calls it by name.
				if named(c, name) {
					c.Policies = append(c.Policies, api.Policy{Name: "mine", From: zoneOf(c, places(c)[0].iface), To: "outside", Action: api.PolicyActionAllow, Sources: &[]string{name}})
				}
				changes, uses, err := Goes(c, name, false)
				if err != nil || len(uses) > 0 || len(changes) == 0 && where != "port" {
					t.Errorf("%v, %v, %v", changes, uses, err)
				}
				after := without(c, name)
				Follow(&after, c, around())
				if d := model.Diff(before, after); len(d) > 0 {
					t.Errorf("left: %+v", d)
				}
				if err := Remove(&c, name); err != nil || len(model.Diff(after, c)) > 0 {
					t.Errorf("the catalogue leaves something else: %v %+v", err, model.Diff(after, c))
				}
			})
		}
	}
}

// An object that is in use for something else stays, and the question names it.
func TestDeletingKeepsWhatIsShared(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	name := mustInstall(t, &c, "debian", request(App{System: &System{Login: "needed"}})).Name
	c.Addresses = append(c.Addresses,
		api.Address{Name: "other", Type: api.AddressTypeStatic, Values: &[]string{"192.168.1.9"}},
		api.Address{Name: "servers", Type: api.AddressTypeGroup, Members: &[]string{name, "other"}})
	c.Policies = append(c.Policies, api.Policy{Name: "two", From: "inside", To: "apps", Action: api.PolicyActionAllow, Destinations: &[]string{name, "other"}})
	valid(t, c)
	_, uses, err := Goes(c, name, false)
	if err != nil || len(uses) != 1 || uses[0].Path[1] != "servers" {
		t.Errorf("%+v %v", uses, err)
	}
	after := without(c, name)
	Follow(&after, c, around())
	valid(t, after)
	if p := policy(after, "two"); p == nil || !slices.Equal(*p.Destinations, []string{"other"}) {
		t.Errorf("%+v", p)
	}
	if !named(after, name) || policy(after, "inside-to-debian") != nil {
		t.Error("the group lost its member, or the policy is still there")
	}
}

// The network for apps goes with the last one in it, unless it serves something else.
func TestNetworkForAppsGoesLast(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	before := model.Clone(c)
	mustInstall(t, &c, "ntfy", api.InstallRequest{})
	mustInstall(t, &c, "debian", request(App{System: &System{Login: "needed"}}))
	there := func(c model.Config) bool { _, ok := model.FindInterface(c, "apps"); return ok }
	if err := Delete(&c, "ntfy"); err != nil || !there(c) {
		t.Fatalf("the other one lost its network: %v", err)
	}
	used := model.Clone(c)
	used.Policies = append(used.Policies, api.Policy{Name: "mine", From: "inside", To: "apps", Action: api.PolicyActionAllow})
	if err := Delete(&used, "debian"); err != nil || !there(used) {
		t.Errorf("a policy lost its zone: %v", err)
	}
	valid(t, used)
	if err := Delete(&c, "debian"); err != nil || len(model.Diff(before, c)) > 0 {
		t.Errorf("left: %v %+v", err, model.Diff(before, c))
	}
}

func TestMachineMoves(t *testing.T) {
	to := func(c model.Config, iface, address string) model.Config {
		c = model.Clone(c)
		x := &(*c.VirtualMachines)[0]
		if iface != "" {
			x.Interface = iface
		}
		if address != "" {
			x.Address = address
		}
		return c
	}
	change := func(before, c model.Config) model.Config {
		t.Helper()
		Follow(&c, before, around())
		if err := Assign(&c, around()); err != nil {
			t.Fatal(err)
		}
		return c
	}
	at := func(c model.Config) string { return model.Machines(model.Effective(c))[0].Address }

	c := engine.FirstConfig([]string{"eth0", "eth1"})
	c.Zones = append(c.Zones, api.Zone{Name: "guests", Interfaces: []string{"guest"}})
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "guest", Type: api.InterfaceTypeVlan, Parent: model.Ptr("eth1"), VlanId: model.Ptr(20), Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.20.1/24"}})
	q := request(App{System: &System{Login: "needed"}})
	q.From = &[]string{"inside", "guests"}
	mustInstall(t, &c, "debian", q)

	// Another address in the same network.
	next := change(c, to(c, "", "192.168.50.77"))
	valid(t, next)
	if at(next) != "192.168.50.77" || policy(next, "inside-to-debian") == nil || model.Effective(next).Addresses == nil {
		t.Errorf("%s", at(next))
	}
	if d := model.Diff(c, next); len(d) != 1 {
		t.Errorf("more than the address changed: %+v", d)
	}

	// To the network inside, whose devices then need no policy. The form still has the
	// name of its address.
	next = change(c, to(c, "eth1", ""))
	valid(t, next)
	if !strings.HasPrefix(at(next), "192.168.1.") || policy(next, "inside-to-debian") != nil || policy(next, "guests-to-debian").To != "inside" {
		t.Errorf("%s %+v", at(next), next.Policies)
	}
	// And back again.
	next = change(next, to(next, "apps", "auto"))
	valid(t, next)
	if !strings.HasPrefix(at(next), "192.168.50.") || policy(next, "guests-to-debian").To != "apps" {
		t.Errorf("%s %+v", at(next), next.Policies)
	}

	// In two steps, as on the command line, where a router gives the addresses.
	step := change(next, to(next, "eth0", ""))
	if len(model.Validate(step)) == 0 || model.Machines(step)[0].Address != Auto {
		t.Errorf("an address in a network that only a router knows: %s", at(step))
	}
	step = change(step, to(step, "", "10.9.8.7"))
	valid(t, step)
	if at(step) != "10.9.8.7" || policy(step, "guests-to-debian").To != "outside" {
		t.Errorf("%s %+v", at(step), step.Policies)
	}
	gone := without(step, "debian")
	Follow(&gone, step, around())
	if named(gone, "debian") || policy(gone, "guests-to-debian") != nil {
		t.Error("something stays after moving and deleting")
	}
}

// Versions up to 0.2.11 forwarded ports to a machine in the network for apps.
func TestMachineNoLongerNeedsForwards(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mustInstall(t, &c, "debian", request(App{System: &System{Login: "needed"}}))
	e := c.Interfaces[1]
	before := model.Clone(c)
	answer(&c, "eth1", netip.MustParseAddr("192.168.1.14"))
	c.Addresses = append(c.Addresses, api.Address{Name: "debian-front", Type: api.AddressTypeStatic, Values: &[]string{"192.168.1.14"}})
	for i, p := range c.Policies {
		if p.Name == "inside-to-debian" {
			c.Policies[i].Destinations, c.Policies[i].SendTo = &[]string{"debian-front"}, &api.SendTo{Address: model.Ptr("debian")}
		}
	}
	valid(t, c)
	next := model.Clone(c)
	(*next.VirtualMachines)[0].Interface = "eth1"
	(*next.VirtualMachines)[0].Address = "192.168.1.14"
	Follow(&next, c, around())
	valid(t, next)
	if named(next, "debian-front") || len(model.List(next.Interfaces[1].Addresses)) != len(model.List(e.Addresses)) || policy(next, "inside-to-debian") != nil {
		t.Errorf("%+v", model.Diff(before, next))
	}
}

func TestDeletingLeavesTheSchedulesForBackups(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	for _, n := range []string{"one", "two"} {
		c.Containers = model.Ptr(append(model.Containers(c), api.Container{Name: n, Image: "x", Interface: "eth1", Address: "auto"}))
	}
	c.WorkloadBackup = &api.WorkloadBackup{Schedules: &[]api.WorkloadBackupSchedule{
		{Name: "all", Destination: "nas"}, {Name: "both", Destination: "nas", Containers: &[]string{"one", "two"}}, {Name: "single", Destination: "nas", Containers: &[]string{"one"}},
	}}
	before := model.Clone(c)
	next := without(c, "one")
	Follow(&next, before, Surroundings{})
	l := model.WorkloadSchedules(next)
	// One without a name left would back up everything.
	if len(l) != 2 || l[0].Name != "all" || l[1].Name != "both" || !slices.Equal(*l[1].Containers, []string{"two"}) {
		t.Errorf("%+v", l)
	}
	if got := model.List(model.WorkloadSchedules(before)[2].Containers); !slices.Equal(got, []string{"one"}) {
		t.Errorf("the earlier configuration changed: %v", got)
	}
}
