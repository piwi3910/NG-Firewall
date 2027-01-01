package model

import (
	"reflect"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/schema"
)

func linked(t *testing.T) Config {
	t.Helper()
	var c Config
	if err := fill(&c, `{
	"interfaces":[{"name":"enp3s0","type":"ethernet","mode":"dhcp"},{"name":"wg0","type":"wireguard","mode":"none","wireguard":{"privateKey":"secret1"}}],
	"zones":[{"name":"inside","interfaces":["enp3s0","wg0"]},{"name":"outside","interfaces":[]}],
	"addresses":[{"name":"nas","type":"static","values":["10.0.0.1"]},{"name":"all","type":"group","members":["nas"]}],
	"policies":[{"name":"web","from":"inside","to":"outside","action":"allow","sources":["all","nas"]}],
	"standards":[{"name":"internet","to":"outside"}],
	"dhcp":[{"interface":"enp3s0","start":"","end":""}],
	"routing":{"ospf":{"interfaces":[{"interface":"wg0"}]}},
	"users":[{"name":"eye","password":"hash1"},{"name":"ear","password":"hash2"}],
	"groups":[{"name":"all","members":["eye"]}],
	"notificationRules":[{"name":"r","to":[],"log":"action:blocked policy:web -from:\"inside\" web"}],
	"subnets":[{"name":"lab","prefix":"10.1.0.0/16"}],
	"central":{"shared":[{"name":"sites","config":{"addresses":[{"name":"nas","type":"static"}],"policies":[{"name":"p","from":"inside","to":"","action":"allow","sources":["nas","lab"]}]}}]}
	}`); err != nil {
		t.Fatal(err)
	}
	Normalize(&c)
	Link(Config{}, &c)
	return c
}

// Whoever sends an entry back with another name does not have to change what names it.
func TestNamesFollowTheEntry(t *testing.T) {
	old := linked(t)
	c := Clone(old)
	c.Zones[0].Name, c.Zones[1].Name = "lan", "internet"
	c.Interfaces[1].Name = "vpn"
	c.Addresses[0].Name = "store"
	c.Policies[0].Name = "surf"
	c.Users[0].Name = "sight"
	(*c.Subnets)[0].Name = "desk"
	(*(*c.Central.Shared)[0].Config).Addresses[0].Name = "disk"
	was := Link(old, &c)
	got := toMap(c)
	want := toMap(Clone(old))
	for what, x := range map[string][2]string{
		"zone members": {strings.Join(c.Zones[0].Interfaces, " "), "enp3s0 vpn"},
		"from":         {c.Policies[0].From, "lan"},
		"to":           {c.Policies[0].To, "internet"},
		"standard":     {(*c.Standards)[0].To, "internet"},
		"sources":      {strings.Join(List(c.Policies[0].Sources), " "), "all store"},
		"group":        {strings.Join(List(c.Addresses[1].Members), " "), "store"},
		"members":      {strings.Join(List(c.Groups[0].Members), " "), "sight"},
		"ospf":         {(*c.Routing.Ospf.Interfaces)[0].Interface, "vpn"},
		"log":          {Str((*c.NotificationRules)[0].Log), `action:blocked policy:surf -from:"lan" web`},
		// A shared configuration has names of its own, and uses our address plan.
		"shared":      {strings.Join(List((*c.Central.Shared)[0].Config.Policies[0].Sources), " "), "disk desk"},
		"shared zone": {(*c.Central.Shared)[0].Config.Policies[0].From, "inside"},
	} {
		if x[0] != x[1] {
			t.Errorf("%s: %q, want %q", what, x[0], x[1])
		}
	}
	// What was there, with the new names, is what is there now.
	if !reflect.DeepEqual(toMap(was), got) {
		t.Errorf("before, with new names\n%v\nnow\n%v", toMap(was), got)
	}
	if !reflect.DeepEqual(want, toMap(old)) {
		t.Error("Link changed the earlier configuration")
	}
	var out []string
	for _, x := range Diff(old, c) {
		if x.Kind != api.ChangeKindRenamed {
			t.Errorf("unexpected change %v", x)
		}
		out = append(out, strings.Join(x.Path, " "))
	}
	if len(out) != 8 {
		t.Error("renamed", out)
	}
	// And back.
	back := Clone(c)
	rs := Renames(old, c)
	back, ok := Rename(back, Back(rs))
	if !ok || !reflect.DeepEqual(toMap(back), want) {
		t.Errorf("not the same after going back\n%v\n%v", toMap(back), want)
	}
}

func TestLinkKeepsSecretsAndOrder(t *testing.T) {
	old := linked(t)
	c := MaskSecrets(old)
	// ear is deleted, and eye gets that name.
	c.Users = c.Users[:1]
	c.Users[0].Name = "ear"
	c.Interfaces[1].Name = "vpn"
	RestoreSecrets(&c, Link(old, &c))
	if Str(c.Users[0].Password) != "hash1" || Str(c.Interfaces[1].Wireguard.PrivateKey) != "secret1" {
		t.Error("the secrets did not stay with their entries", Str(c.Users[0].Password), Str(c.Interfaces[1].Wireguard.PrivateKey))
	}
	kinds := ""
	for _, x := range Diff(old, c) {
		kinds += string(x.Kind) + " " + strings.Join(x.Path, " ") + "; "
	}
	if kinds != "renamed interfaces vpn; renamed users ear; removed users ear; " {
		t.Error(kinds)
	}
	// Two entries exchange their names, and what uses them is not touched by hand.
	c = Clone(old)
	c.Zones[0].Name, c.Zones[1].Name = "outside", "inside"
	Link(old, &c)
	if c.Policies[0].From != "inside" {
		t.Error("a name that exists was changed")
	}
}

// Clients from before entries had a uuid, and the command line, can leave it out.
func TestIdentify(t *testing.T) {
	old := linked(t)
	c := Clone(old)
	c.Zones[0].Uuid = nil
	c.Zones = append(c.Zones, api.Zone{Name: "copy", Uuid: c.Zones[1].Uuid}, api.Zone{Name: "bad", Uuid: Ptr(`"; drop`)})
	Link(old, &c)
	if *c.Zones[0].Uuid != *old.Zones[0].Uuid || *c.Zones[1].Uuid != *old.Zones[1].Uuid {
		t.Error("an entry is not known any more")
	}
	if Str(c.Zones[2].Uuid) == *c.Zones[1].Uuid || !entryIDRE.MatchString(Str(c.Zones[3].Uuid)) {
		t.Error("a copy has the uuid of the original, or a wrong one was taken")
	}
	// Two copies of an old configuration agree.
	bare := func() Config {
		m := toMap(old)
		schema.TakeIDs(schema.Root, m)
		return fromMap(m)
	}
	x, y := bare(), bare()
	Identify(&x)
	Identify(&y)
	if Str(x.Zones[0].Uuid) == "" || !reflect.DeepEqual(toMap(x), toMap(y)) {
		t.Error("the same configuration got other uuids")
	}
	if d := Diff(bare(), old); len(d) != 0 {
		t.Error("a uuid counts as a change", d)
	}
}

// Every setting that takes the name of an entry has to say so, or a new name does not
// reach it. These only look as if they did.
func TestSettingsSayWhatTheyName(t *testing.T) {
	lists := map[string]bool{}
	var walk func(n *schema.Node, path string)
	for _, c := range schema.Root.Children {
		if c.Kind == schema.Collection {
			lists[strings.TrimSuffix(c.JSON, "s")] = true
			lists[c.JSON] = true
		}
	}
	walk = func(n *schema.Node, path string) {
		for _, c := range n.Children {
			at := path + "." + c.JSON
			if c.Kind == schema.Collection && c.ByJSON(schema.ID) == nil {
				t.Errorf("the entries of %s have no uuid", at)
			}
			plain := (c.Kind == schema.Leaf || c.Kind == schema.List) && c.Type == "string" && len(c.Enum) == 0
			if plain && lists[c.JSON] && len(c.Refs) == 0 && !namesNothing[c.JSON] {
				t.Errorf("%s has no x-ref", at)
			}
			walk(c, at)
		}
	}
	walk(schema.Root, "")
}

// namesNothing are settings that are called like a list but do not name its entries.
var namesNothing = map[string]bool{"addresses": true, "address": true, "certificate": true, "device": true, "app": true}
