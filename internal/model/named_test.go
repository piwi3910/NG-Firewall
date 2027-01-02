package model

import (
	"reflect"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

func namedConfig() Config {
	return Config{
		Addresses: []api.Address{
			{Name: "gw", Type: api.AddressTypeStatic, Values: &[]string{"192.0.2.1"}},
			{Name: "branch", Type: api.AddressTypeStatic, Values: &[]string{"10.2.0.0/16", "10.4.0.0-10.4.1.255"}},
			{Name: "all", Type: api.AddressTypeGroup, Members: &[]string{"gw", "branch"}},
			{Name: "loop", Type: api.AddressTypeGroup, Members: &[]string{"loop"}},
			{Name: "empty", Type: api.AddressTypeStatic},
			{Name: "moving", Type: api.AddressTypeDns, Values: &[]string{"example.com"}},
		},
		Subnets: &[]api.Subnet{{Name: "lan", Prefix: "10.9.0.0/24"}},
	}
}

func TestNamesStandForAddresses(t *testing.T) {
	c := namedConfig()
	c.Routes = []api.Route{{Destination: "10.7.0.0/16", Gateway: "gw"}}
	c.Interfaces = []api.Interface{{Name: "wg0", Wireguard: &api.WireguardSettings{
		ClientDns: &[]string{"gw", "192.0.2.1", "9.9.9.9"},
		Peers:     &[]api.WireguardPeer{{Name: "p", Networks: &[]string{"all", "lan", "10.8.0.2/32"}}},
	}}}
	c.SshServers = &[]api.SshServer{{Name: "s", Address: "branch"}, {Name: "t", Address: "gw"}}
	before := toMap(c)
	got := Effective(c)
	if !reflect.DeepEqual(before, toMap(c)) {
		t.Fatal("Effective changed its input")
	}
	if g := got.Routes[0].Gateway; g != "192.0.2.1" {
		t.Errorf("gateway %q", g)
	}
	w := got.Interfaces[0].Wireguard
	if l := strings.Join(*w.ClientDns, " "); l != "192.0.2.1 9.9.9.9" {
		t.Errorf("DNS %q", l)
	}
	if l := strings.Join(*(*w.Peers)[0].Networks, " "); l != "10.2.0.0/16 10.4.0.0/23 192.0.2.1/32 10.9.0.0/24 10.8.0.2/32" {
		t.Errorf("networks %q", l)
	}
	// A host name that is also the name of an object with several addresses stays.
	if s := *got.SshServers; s[0].Address != "branch" || s[1].Address != "192.0.2.1" {
		t.Errorf("SSH servers %v", s)
	}
	if !reflect.DeepEqual(toMap(got), toMap(Effective(got))) {
		t.Error("the second time changes something")
	}
}

func TestUnsuitedObjects(t *testing.T) {
	for name, want := range map[string]string{
		"branch": "more than one", "loop": "contains itself", "empty": "no addresses", "moving": "change by themselves", "lan": "more than one address", "nobody": "",
	} {
		c := namedConfig()
		c.Routes = []api.Route{{Destination: "10.7.0.0/16", Gateway: name}}
		var found []string
		for _, p := range Validate(c) {
			if strings.Join(p.Path, " ") == "routes 10.7.0.0/16 gateway" {
				found = append(found, p.Message)
			}
		}
		if len(found) != 1 || !strings.Contains(found[0], want) {
			t.Errorf("%s: %q", name, found)
		}
		if g := Effective(c).Routes[0].Gateway; g != name {
			t.Errorf("%s became %q", name, g)
		}
	}
}

// Every property with x-object must be one that the walk understands.
func TestEveryObjectField(t *testing.T) {
	var check func(n *schema.Node, path string)
	count := 0
	check = func(n *schema.Node, path string) {
		if n.Object != "" {
			count++
			if n.Object != "address" && n.Object != "network" && n.Object != "host" || n.Type != "string" {
				t.Errorf("%s: x-object %q on %s", path, n.Object, n.Type)
			}
		}
		for _, c := range n.Children {
			check(c, path+"."+c.JSON)
		}
	}
	check(schema.Root, "")
	if count < 41 {
		t.Errorf("only %d properties", count)
	}
}

func TestSameNetworks(t *testing.T) {
	c := namedConfig()
	if !SameNetworks(c, []string{"branch", "gw"}, []string{"10.4.0.0/23", "192.0.2.1", "10.2.0.0/16"}) {
		t.Error("the same networks look different")
	}
	if SameNetworks(c, []string{"branch"}, []string{"10.2.0.0/16"}) {
		t.Error("different networks look the same")
	}
}
