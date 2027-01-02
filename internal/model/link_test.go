package model

import (
	"reflect"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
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

func TestARenamedTransferKeyKeepsItsSecret(t *testing.T) {
	hosted := []api.DnsHosted{{Name: "key/one", Secret: Ptr("hidden")}}
	next := Config{DnsFilter: &api.DnsFilter{Hosted: &hosted}}
	Link(Config{}, &next)
	c := MaskSecrets(next)
	(*c.DnsFilter.Hosted)[0].Name = "key/two"
	RestoreSecrets(&c, Link(next, &c))
	if got := Str((*c.DnsFilter.Hosted)[0].Secret); got != "hidden" {
		t.Error("the secret is gone:", got)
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
var namesNothing = map[string]bool{"addresses": true, "address": true, "certificate": true, "device": true, "app": true, "service": true}

func TestFindingsFollow(t *testing.T) {
	to := func(n *schema.Node, name string) string {
		if name == "web" && n.Refs[0] == "policies" || name == "out-side" && n.Refs[0] == "zones" || name == "web" && n.Refs[0] == "backups" {
			return "new"
		}
		return name
	}
	for v, want := range map[string]string{
		"unused/web":                          "unused/new",
		"unused/web.inner":                    "unused/new.inner",
		"unused/other":                        "unused/other",
		"management-from-internet/out-side":   "management-from-internet/new",
		"service-from-internet/dns-out-side":  "service-from-internet/dns-new",
		"service-from-internet/snmp-out-side": "service-from-internet/snmp-new",
		"unused-objects/web":                  "unused-objects/web",
		"endless-token/web-x":                 "endless-token/web-x",
		"two-factor":                          "two-factor",
		"weak-encryption/backups.type.web":    "weak-encryption/backups.type.new",
	} {
		if got := findingOf(v, to); got != want {
			t.Errorf("%s is %s, want %s", v, got, want)
		}
	}
	if x, _ := listOf(schema.Root, map[string]any{}, "signIn.providers"); x == nil {
		t.Error("there is no list signIn.providers")
	}
	// A service of the same name does not make it unclear.
	old := linked(t)
	old.Services = []api.Service{{Name: "web"}}
	old.SecurityCheck = &api.SecurityCheck{Accepted: &[]api.AcceptedFinding{{Finding: "unused/web"}}}
	c := Clone(old)
	c.Policies[0].Name = "surf"
	Link(old, &c)
	if f := (*c.SecurityCheck.Accepted)[0].Finding; f != "unused/surf" {
		t.Error(f)
	}
}

func TestBeginningsOfNamesStay(t *testing.T) {
	old := linked(t)
	(*old.NotificationRules)[0].Log = Ptr(`from:inside* from:inside -from:"inside*" to:inside`)
	c := Clone(old)
	c.Zones[0].Name = "lan"
	Link(old, &c)
	if s := Str((*c.NotificationRules)[0].Log); s != `from:inside* from:lan -from:"inside*" to:lan` {
		t.Error(s)
	}
}

func TestMove(t *testing.T) {
	r := func(from, to string) Renamed { return Renamed{Collection: "addresses", From: from, To: to} }
	for _, x := range []struct {
		rs         []Renamed
		have, want map[string]string
	}{
		{[]Renamed{r("a", "b")}, map[string]string{"a": "A", "b": "B", "x": "X"}, map[string]string{"b": "A", "a": "B", "x": "X"}},
		{[]Renamed{r("a", "b")}, map[string]string{"b": "B"}, map[string]string{"a": "B"}},
		{[]Renamed{r("a", "b"), r("b", "a")}, map[string]string{"a": "A", "b": "B"}, map[string]string{"a": "B", "b": "A"}},
		{[]Renamed{r("a", "b"), r("b", "c")}, map[string]string{"a": "A", "b": "B", "c": "C"}, map[string]string{"a": "C", "b": "A", "c": "B"}},
	} {
		m := map[string]string{}
		for k, v := range x.have {
			m[k] = v
		}
		Move(m, "addresses", x.rs)
		if !reflect.DeepEqual(m, x.want) {
			t.Errorf("%v: %v, want %v", x.have, m, x.want)
		}
		Move(m, "addresses", Back(x.rs))
		if !reflect.DeepEqual(m, x.have) {
			t.Errorf("back: %v, want %v", m, x.have)
		}
	}
}

func TestWordsOfASearch(t *testing.T) {
	for in, want := range map[string]string{
		`-From:"Inside" x`:          `-From:"lan" x`,
		`"from:inside" to:outside`:  `from:"lan" to:outside`,
		`keyword:"x from:inside"`:   `keyword:"x from:inside"`,
		`FROM:INSIDE  "a b" name:"`: `FROM:lan  "a b" name:"`,
		`from:inside-2`:             `from:inside-2`,
	} {
		old := linked(t)
		(*old.NotificationRules)[0].Log = &in
		c := Clone(old)
		c.Zones[0].Name = "lan"
		Link(old, &c)
		if got := Str((*c.NotificationRules)[0].Log); got != want {
			t.Errorf("%s became %s, want %s", in, got, want)
		}
	}
}

func TestMeanwhile(t *testing.T) {
	run := linked(t)
	d := Clone(run)
	d.Zones[0].Name = "lan"
	Link(run, &d)
	c := Clone(d)
	c.Zones = append(c.Zones, api.Zone{Name: "inside"})
	Link(d, &c)
	to, back := Meanwhile(c, Renames(run, c))
	known, ok := Rename(c, to)
	if !ok || known.Zones[0].Name != "inside" || known.Policies[0].From != "inside" || known.Zones[len(known.Zones)-1].Name != "~inside" {
		t.Fatalf("%v %+v", ok, known.Zones)
	}
	if got, ok := Rename(known, back); !ok || !reflect.DeepEqual(toMap(got), toMap(c)) {
		t.Errorf("%v %+v", ok, got.Zones)
	}
}

func TestTheProxyFollowsItsZone(t *testing.T) {
	old := linked(t)
	if err := fill(&old, `{"proxy":{"from":["inside"],"sources":["nas"]}}`); err != nil {
		t.Fatal(err)
	}
	c := Clone(old)
	c.Zones[0].Name = "home"
	c.Addresses[0].Name = "store"
	Link(old, &c)
	if z, a := (*c.Proxy.From)[0], (*c.Proxy.Sources)[0]; z != "home" || a != "store" {
		t.Errorf("the proxy serves %s and %s", z, a)
	}
}
