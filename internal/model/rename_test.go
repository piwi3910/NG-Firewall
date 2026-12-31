package model

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

func used(t *testing.T, c Config, shared, coll, name string) string {
	t.Helper()
	l, err := References(c, shared, coll, name)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range l {
		out = append(out, strings.Join(r.Path, " "))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func TestRename(t *testing.T) {
	c := namedConfig()
	c.Zones = []api.Zone{{Name: "gw"}}
	c.Policies = []api.Policy{{Name: "p", From: "gw", Sources: &[]string{"branch", "gw"}}}
	c.Routes = []api.Route{{Destination: "10.7.0.0/16", Gateway: "gw"}}
	c.SshServers = &[]api.SshServer{{Name: "s", Address: "gw"}, {Name: "t", Address: "branch"}}
	const uses = "addresses all members, policies p sources, routes 10.7.0.0/16 gateway, sshServers s address"
	if s := used(t, c, "", "addresses", "gw"); s != uses {
		t.Errorf("used in %s", s)
	}
	before := toMap(c)
	got, err := Rename(c, "", "addresses", "gw", "router")
	if err != nil {
		t.Fatal(err)
	}
	if s := used(t, got, "", "addresses", "router"); s != uses {
		t.Errorf("after it, used in %s", s)
	}
	if s := used(t, got, "", "addresses", "gw"); s != "" {
		t.Errorf("the old name is still in %s", s)
	}
	if got.Policies[0].From != "gw" || got.Zones[0].Name != "gw" {
		t.Error("the zone of the same name changed")
	}
	if !reflect.DeepEqual(before, toMap(c)) {
		t.Error("Rename changed its input")
	}
	// An SSH server that is called like an object with several addresses is a host name.
	if got, _ = Rename(c, "", "addresses", "branch", "office"); (*got.SshServers)[1].Address != "branch" || (*got.Policies[0].Sources)[0] != "office" {
		t.Error("a host name changed, or the policy did not")
	}
	for _, x := range [][3]string{{"addresses", "nobody", "x"}, {"addresses", "gw", "branch"}, {"addresses", "gw", " "}, {"system", "gw", "x"}, {"nothing", "gw", "x"}} {
		if _, err := Rename(c, "", x[0], x[1], x[2]); err == nil {
			t.Errorf("%v was accepted", x)
		}
	}
}

func TestRenameUnclear(t *testing.T) {
	c := Config{Users: []api.User{{Name: "team"}}, Groups: []api.Group{{Name: "team"}},
		Policies: []api.Policy{{Name: "p", Users: &[]string{"team"}}}}
	if _, err := Rename(c, "", "groups", "team", "staff"); err == nil {
		t.Error("a policy that can mean a user and a group was changed")
	}
	c.Users = nil
	if got, err := Rename(c, "", "groups", "team", "staff"); err != nil || (*got.Policies[0].Users)[0] != "staff" {
		t.Error("the group kept its name", err)
	}
}

func TestRenameShared(t *testing.T) {
	c := Config{}
	c.Addresses = []api.Address{{Name: "nas", Type: api.AddressTypeStatic, Values: &[]string{"10.0.0.1"}}}
	in := api.SharedConfig{Name: "sites"}
	if err := fill(&in, `{"config":{"addresses":[{"name":"nas","type":"static"}],"policies":[{"name":"p","from":"","to":"","action":"allow","sources":["nas"]}]}}`); err != nil {
		t.Fatal(err)
	}
	c.Central = &api.Central{Shared: &[]api.SharedConfig{in}}
	if s := used(t, c, "", "addresses", "nas"); s != "" {
		t.Errorf("this firewall uses it in %s", s)
	}
	got, err := Rename(c, "sites", "addresses", "nas", "store")
	if err != nil {
		t.Fatal(err)
	}
	if s := used(t, got, "sites", "addresses", "store"); s != "policies p sources" || got.Addresses[0].Name != "nas" {
		t.Errorf("used in %s", s)
	}
}

func fill(v any, s string) error { return json.Unmarshal([]byte(s), v) }

// Models name their provider as a part of each target.
func TestRenameInAiGateway(t *testing.T) {
	c := Config{
		Groups: []api.Group{{Name: "kids"}},
		AiGateway: &api.AiGateway{
			Providers: &[]api.AiProvider{{Name: "claude", Type: "anthropic"}, {Name: "home", Type: "other"}},
			Models:    &[]api.AiModel{{Name: "fast", Targets: &[]string{"claude/a/b", "home/claude"}}},
			Profiles:  &[]api.AiProfile{{Name: "children", Users: &[]string{"kids"}, Models: &[]string{"fast"}}},
		},
	}
	uses, err := References(c, "", "aiGateway.providers", "claude")
	if err != nil || len(uses) != 1 {
		t.Fatal(uses, err)
	}
	for _, x := range [][3]string{{"aiGateway.providers", "claude", "anthro"}, {"aiGateway.models", "fast", "quick"}, {"groups", "kids", "children"}} {
		if c, err = Rename(c, "", x[0], x[1], x[2]); err != nil {
			t.Fatal(err)
		}
	}
	p := (*c.AiGateway.Profiles)[0]
	if got := List((*c.AiGateway.Models)[0].Targets); got[0] != "anthro/a/b" || got[1] != "home/claude" {
		t.Error(got)
	}
	if List(p.Models)[0] != "quick" || List(p.Users)[0] != "children" {
		t.Error(List(p.Models), List(p.Users))
	}
}
