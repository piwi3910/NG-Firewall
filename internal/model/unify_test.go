package model

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func network() Config {
	c := Config{
		Interfaces: []api.Interface{
			{Name: "wan", Type: "ethernet", Mode: "static", Addresses: &[]string{"203.0.113.2/24"}},
			{Name: "lan", Type: "ethernet", Mode: "static", Addresses: &[]string{"10.0.0.1/24"}},
			{Name: "dmz", Type: "ethernet", Mode: "static", Addresses: &[]string{"192.168.1.1/24"}},
		},
		Zones: []api.Zone{{Name: "outside", Interfaces: []string{"wan"}}, {Name: "inside", Interfaces: []string{"lan"}}, {Name: "servers", Interfaces: []string{"dmz"}}},
	}
	Normalize(&c)
	return c
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Turning the old lists into policies and those into lists again must give the
// lists there were.
func TestOldListsComeBack(t *testing.T) {
	c := network()
	c.Addresses = []api.Address{{Name: "guest", Type: "static", Values: &[]string{"10.0.0.9"}}}
	c.Policies = []api.Policy{{Name: "web", From: "inside", To: "outside", Action: "allow"}}
	c.PolicyRoutes = &[]api.PolicyRoute{
		{Name: "not", From: "inside", Normal: ptr(true), Destinations: &[]string{"guest"}},
		{Name: "web", From: "inside", Gateway: ptr("203.0.113.9"), Strict: ptr(true)},
	}
	c.SourceNat = []api.SourceNat{
		{Name: "keep", To: "outside", Sources: &[]string{"guest"}, Keep: ptr(true)},
		{Name: "early", From: ptr("servers"), To: "outside"},
		{Name: "fixed", From: ptr("inside"), To: "outside", Sources: &[]string{"guest"}, Address: ptr("203.0.113.7")},
		{Name: "internet", To: "outside", Ipv6: ptr(true)},
		{Name: "off", To: "servers", Disabled: ptr(true)},
	}
	c.DestinationNat = []api.DestinationNat{
		{Name: "ssh", From: "outside", Protocol: "tcp", Port: "2222", Target: "192.168.1.5", TargetPort: ptr("22"), Sources: &[]string{"guest"}},
		{Name: "games", From: "outside", Protocol: "udp", Port: "4000-4100", Target: "192.168.1.6"},
		{Name: "named", From: "outside", Protocol: "tcp", Port: "https", Target: "192.168.1.6", Address: ptr("203.0.113.8")},
	}
	c.PublishedServices = &[]api.PublishedService{{Name: "shop", From: []string{"outside", "inside"}, Mode: "https", Port: 8443, Certificate: ptr("shop"), Log: ptr(true),
		Address: ptr("203.0.113.3"), Servers: []api.PublishedServer{{Name: "a", Address: "192.168.1.10", Port: 80}}, Balance: ptr(api.PublishedServiceBalance("source")),
		Protection: &api.WebFirewallProtection{Mode: ptr(api.WebFirewallMode("block")), Level: ptr(2)}}}
	before := Effective(c)
	n := Clone(c)
	Modernize(&n)
	if Legacy(n) {
		t.Fatal("something old is left")
	}
	again := Clone(n)
	Modernize(&again)
	if !reflect.DeepEqual(n, again) {
		t.Error("a second time changes more")
	}
	after := Effective(n)
	if !reflect.DeepEqual(after, Effective(after)) {
		t.Error("Effective changes its own result")
	}
	// Names and the way a port is written may differ.
	for i := range before.DestinationNat {
		b, _ := ForwardPorts(before, before.DestinationNat[i])
		a, _ := ForwardPorts(after, after.DestinationNat[i])
		if !reflect.DeepEqual(a, b) {
			t.Errorf("ports %v, want %v", a, b)
		}
		before.DestinationNat[i].Port, after.DestinationNat[i].Port = "", ""
	}
	for i := range after.SourceNat {
		after.SourceNat[i].Name = PolicyOf(after.SourceNat[i].Name)
		if after.SourceNat[i].Name == "std" {
			after.SourceNat[i].Name = before.SourceNat[i].Name
		}
	}
	(*after.PolicyRoutes)[1].Name = "web"
	// The pool is new, and its settings are in the service as well.
	(*after.PublishedServices)[0].Pool = nil
	for _, x := range [][2]any{{after.PolicyRoutes, before.PolicyRoutes}, {after.SourceNat, before.SourceNat}, {after.DestinationNat, before.DestinationNat}, {after.PublishedServices, before.PublishedServices}, {after.Policies, before.Policies}} {
		if g, w := asJSON(t, x[0]), asJSON(t, x[1]); g != w {
			t.Errorf("got %s\nwant %s", g, w)
		}
	}
}

// A port forward and the policy that lets its traffic in become one policy.
func TestForwardJoinsItsPolicy(t *testing.T) {
	c := network()
	c.Addresses = []api.Address{{Name: "web", Type: "static", Values: &[]string{"192.168.1.5"}}}
	c.Policies = []api.Policy{
		{Name: "out", From: "inside", To: "outside", Action: "allow"},
		{Name: "to-web", From: "outside", To: "servers", Destinations: &[]string{"web"}, Services: &[]string{"https-tcp"}, Action: "allow"},
	}
	c.DestinationNat = []api.DestinationNat{{Name: "web", From: "outside", Protocol: "tcp", Port: "443", Target: "192.168.1.5"}}
	if l := portsOf(withServices(c), []string{"https-tcp"}, "tcp"); len(l) == 0 {
		(*c.Policies[1].Services)[0] = "https"
	}
	Modernize(&c)
	if len(c.Policies) != 2 || c.Policies[1].SendTo == nil || c.Policies[1].Destinations != nil {
		t.Fatal(asJSON(t, c.Policies))
	}
	e := Effective(c)
	if len(e.DestinationNat) != 1 || e.DestinationNat[0].Target != "192.168.1.5" || len(e.Policies) != 2 || e.Policies[1].To != "servers" {
		t.Error(asJSON(t, e.DestinationNat), asJSON(t, e.Policies))
	}
}

// The first policy that matches decides about everything, not only about allow
// or deny.
func TestEarlierPoliciesKeepTheStandard(t *testing.T) {
	c := network()
	c.Standards = &[]api.Standard{{Name: "internet", To: "outside", Sender: &api.PolicySender{Use: ptr(api.PolicySenderUseOutgoing)}}}
	c.Addresses = []api.Address{{Name: "guest", Type: "static", Values: &[]string{"10.0.0.9"}}}
	c.Policies = []api.Policy{
		{Name: "guest", From: "inside", To: "outside", Sources: &[]string{"guest"}, Action: "allow"},
		{Name: "rest", From: "inside", To: "outside", Action: "allow", Sender: &api.PolicySender{Use: ptr(api.PolicySenderUseAddress), Address: ptr("203.0.113.7")}, WayOut: &api.PolicyWayOut{Gateway: ptr("203.0.113.9")}},
		{Name: "after", From: "inside", To: "servers", Action: "allow"},
	}
	e := Effective(c)
	var names []string
	for _, s := range e.SourceNat {
		names = append(names, s.Name+" "+Str(s.Address))
	}
	if want := []string{"guest ", "rest 203.0.113.7", "std/internet "}; !reflect.DeepEqual(names, want) {
		t.Errorf("%q", names)
	}
	r := List(e.PolicyRoutes)
	if len(r) != 2 || !Bool(r[0].Normal) || Str(r[0].To) != "outside" || Str(r[1].Gateway) == "" {
		t.Error(asJSON(t, r))
	}
}
