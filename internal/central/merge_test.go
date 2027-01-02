package central

import (
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// written makes a configuration from text, on top of a new firewall.
func written(t *testing.T, commands ...string) model.Config {
	t.Helper()
	tr, err := conf.ToTree(engine.FirstConfig([]string{"a0", "b0"}))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		ws, err := conf.Split(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := conf.Set(tr, ws); err != nil {
			t.Fatalf("%s: %v", c, err)
		}
	}
	c, err := conf.FromTree(tr)
	if err != nil {
		t.Fatal(err)
	}
	return model.Clone(c)
}

func names(ps []api.Policy) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Name)
	}
	return strings.Join(out, " ")
}

func bundle(t *testing.T, commands ...string) Bundle {
	t.Helper()
	b, err := build(written(t, commands...), 7, "dubai")
	if err != nil {
		t.Fatal(err)
	}
	// As it arrives.
	j, _ := json.Marshal(b)
	var out Bundle
	if err := json.Unmarshal(j, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func put(t *testing.T, b Bundle, c model.Config, old []Placed) (model.Config, []Placed) {
	t.Helper()
	out, placed, err := b.put(c, old)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := json.Marshal(placed) // as it is stored
	var stored []Placed
	if err := json.Unmarshal(j, &stored); err != nil {
		t.Fatal(err)
	}
	return out, stored
}

func same(t *testing.T, what string, a, b model.Config) {
	t.Helper()
	if d := model.Diff(a, b); len(d) > 0 {
		t.Errorf("%s: %+v", what, d)
	}
}

const (
	shared   = "central shared all all config "
	second   = "central shared second firewall dubai config "
	defaults = "central shared soft all on-conflict local config "
)

func TestCentralWinsAndLeavesNoTrace(t *testing.T) {
	local := written(t, "policy web from inside to outside action deny", "policy late from inside to outside action deny",
		"dns domain old.example", "address office value 10.0.0.1")
	b := bundle(t, shared+"policy web from inside to outside action allow", shared+"policy first from inside to outside action deny",
		shared+"dns domain new.example", shared+"address office value 10.9.9.9", shared+"address extra value 10.1.1.1",
		"central shared other config dns domain other.example")
	got, placed := put(t, b, local, nil)
	if n := names(got.Policies); n != "web first inside-to-internet late" {
		t.Errorf("order: %s", n)
	}
	if got.Policies[0].Action != api.PolicyActionAllow || *got.Dns.Domain != "new.example" || (*got.Addresses[0].Values)[0] != "10.9.9.9" {
		t.Errorf("the server did not win: %+v", got)
	}
	if len(got.Dns.Forwarders) != 2 {
		t.Error("something the server does not mention is gone")
	}
	again, _ := put(t, b, got, placed)
	same(t, "doing it twice", got, again)
	back, _ := put(t, bundle(t), got, placed)
	same(t, "taking it away", local, back)
	if n := names(back.Policies); n != "inside-to-internet web late" {
		t.Errorf("order after taking it away: %s", n)
	}

	if d, _ := b.broken(got, placed); len(d) > 0 {
		t.Errorf("untouched, yet %+v", d)
	}
	for _, change := range []func(c *model.Config){
		func(c *model.Config) { c.Policies[0].Action = api.PolicyActionDeny },
		func(c *model.Config) { c.Policies = c.Policies[1:] },
		func(c *model.Config) {
			c.Policies = slices.Insert(c.Policies, 0, api.Policy{Name: "sneaky", From: "inside", To: "outside", Action: "allow"})
		},
		func(c *model.Config) { c.Dns.Domain = nil },
	} {
		c := model.Clone(got)
		change(&c)
		if d, _ := b.broken(c, placed); len(d) == 0 {
			t.Errorf("a change of what the server insists on was not noticed: %s", names(c.Policies))
		}
	}
	c := model.Clone(got)
	c.Policies = append(c.Policies, api.Policy{Name: "own", From: "inside", To: "outside", Action: "allow"})
	c.Dns.Forwarders = []string{"8.8.8.8"}
	if d, _ := b.broken(c, placed); len(d) > 0 {
		t.Errorf("own settings are refused: %+v", d)
	}
}

// sample gives everything below n a value, another one for each which. A part
// that can be on is on for 0 and off for 1.
func sample(n *schema.Node, which int) conf.Tree {
	out := conf.Tree{}
	word := []string{"own", "global"}[which]
	for _, c := range n.Children {
		v := any(word)
		switch {
		case len(c.Enum) > 0:
			v = c.Enum[which*(len(c.Enum)-1)]
		case c.Type == "integer":
			v = float64(which + 1)
		case c.Type == "boolean":
			v = which == 0
		}
		switch c.Kind {
		case schema.Object:
			v = sample(c, which)
		case schema.Collection:
			v = []any{conf.Tree{c.Key: "same", "description": word}, conf.Tree{c.Key: word}}
			if c.ByJSON("description") == nil {
				v = []any{conf.Tree{c.Key: "same"}, conf.Tree{c.Key: word}}
			}
		case schema.List:
			v = []any{v}
		}
		out[c.JSON] = v
	}
	return out
}

func TestGlobalWinsInEverySection(t *testing.T) {
	for _, section := range shareable.Children {
		t.Run(section.Name, func(t *testing.T) {
			one := &schema.Node{Kind: schema.Object, Children: []*schema.Node{section}}
			own, global := sample(one, 0), sample(one, 1)
			var placed []Placed
			got := sample(one, 0)
			mix(shareable, got, global, true, nil, &placed)
			var check func(n *schema.Node, path string, own, global, got conf.Tree)
			check = func(n *schema.Node, path string, own, global, got conf.Tree) {
				for _, c := range n.Children {
					here := path + " " + c.Name
					switch c.Kind {
					case schema.Object:
						check(c, here, own[c.JSON].(conf.Tree), global[c.JSON].(conf.Tree), got[c.JSON].(conf.Tree))
					case schema.Collection:
						list := got[c.JSON].([]any)
						if len(list) != 3 {
							t.Errorf("%s has %v", here, list)
						}
						for _, e := range global[c.JSON].([]any) {
							if i := index(c, list, keyAt(c, []any{e}, 0)); i < 0 || !reflect.DeepEqual(list[i], e) {
								t.Errorf("%s: %v is not in %v", here, e, list)
							}
						}
					default:
						if !reflect.DeepEqual(got[c.JSON], global[c.JSON]) {
							t.Errorf("%s is %v", here, got[c.JSON])
						}
					}
				}
			}
			check(one, "", own, global, got)
			if take(got, placed); !reflect.DeepEqual(got, own) {
				t.Errorf("without the server it is %v, not %v", got, own)
			}
		})
	}
}

func TestOffEverywhere(t *testing.T) {
	b := bundle(t, shared+"ips enabled false", shared+"dns-filter enabled false")
	for name, local := range map[string]model.Config{"on": written(t, "ips enabled", "dns-filter enabled"), "never set": written(t)} {
		got, placed := put(t, b, local, nil)
		if got.Ips != nil && model.Bool(got.Ips.Enabled) || got.DnsFilter != nil && model.Bool(got.DnsFilter.Enabled) {
			t.Errorf("%s: still on", name)
		}
		if d, _ := b.broken(got, placed); len(d) > 0 {
			t.Errorf("%s: untouched, yet %+v", name, d)
		}
		yes := true
		c := model.Clone(got)
		c.Ips = &api.Ips{Enabled: &yes}
		if d, _ := b.broken(c, placed); len(d) == 0 {
			t.Errorf("%s: it can be turned on", name)
		}
		back, _ := put(t, bundle(t), got, placed)
		same(t, name, local, back)
	}
	// It has to survive the configuration file, and show as a change.
	c := written(t, shared+"ips enabled false")
	tr, _ := conf.ToTree(c)
	text, err := conf.Block(tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	read, err := conf.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := conf.FromTree(read)
	if s := model.SharedConfigs(again); s[0].Config.Ips == nil || s[0].Config.Ips.Enabled == nil {
		t.Errorf("it is lost in the file:\n%s", text)
	}
	if len(model.Diff(written(t, shared+"dns domain a.example"), written(t, shared+"dns domain a.example", shared+"ips enabled false"))) != 1 {
		t.Error("it is not a change")
	}
}

func TestWhatTheFirewallHadItself(t *testing.T) {
	_, placed := put(t, bundle(t, shared+"address office value 10.9.9.9", shared+"dns domain new.example", shared+"sign-in provider office secret global-one"),
		written(t, "address office value 10.0.0.1", "dns domain old.example", "sign-in provider office secret private-one"), nil)
	var out []string
	for _, p := range placed {
		cmds, err := commands(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, cmds...)
	}
	all := strings.Join(out, "\n")
	for _, want := range []string{"set address office value 10.0.0.1", "set dns domain old.example"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is missing in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "private-one") {
		t.Errorf("shows a secret:\n%s", all)
	}
}

func TestDefaultsGiveWay(t *testing.T) {
	local := written(t, "policy web from inside to outside action deny")
	b := bundle(t, defaults+"policy web from inside to outside action allow", defaults+"policy last from inside to outside action deny", defaults+"dns domain soft.example", defaults+"address office value 10.0.0.1")
	got, placed := put(t, b, local, nil)
	if n := names(got.Policies); n != "inside-to-internet web last" || got.Policies[1].Action != api.PolicyActionDeny {
		t.Errorf("order: %s", n)
	}
	if *got.Dns.Domain != "home.arpa" {
		t.Error("a default replaced a setting of the firewall")
	}
	got.Addresses[0].Values = &[]string{"10.5.5.5"}
	if d, _ := b.broken(got, placed); len(d) > 0 {
		t.Errorf("a default cannot be changed: %+v", d)
	}
	next, _ := put(t, bundle(t), got, placed)
	if len(next.Addresses) != 1 || (*next.Addresses[0].Values)[0] != "10.5.5.5" || names(next.Policies) != "inside-to-internet web" {
		t.Errorf("after taking the defaults away: %+v", next)
	}
}

func TestFirstSharedConfigurationCounts(t *testing.T) {
	b := bundle(t, shared+"policy a from x to y action allow", shared+"address n value 10.0.0.1", second+"policy b from x to y action allow", second+"address n value 10.0.0.2", second+"dns domain second.example")
	got, _ := put(t, b, written(t), nil)
	if names(got.Policies) != "a b inside-to-internet" || (*got.Addresses[0].Values)[0] != "10.0.0.1" || *got.Dns.Domain != "second.example" {
		t.Errorf("%+v", got)
	}
}

func TestSignature(t *testing.T) {
	id, err := peer.Load(filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := peer.Load(filepath.Join(t.TempDir(), "key"))
	s, err := bundle(t, shared+"dns domain x.example").sign(id.Key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.open(id.Fingerprint, "dubai"); err != nil {
		t.Error(err)
	}
	if _, err := s.open(other.Fingerprint, "dubai"); err == nil {
		t.Error("another key was accepted")
	}
	if _, err := s.open(id.Fingerprint, "paris"); err == nil {
		t.Error("the bundle of another firewall was accepted")
	}
	next := s
	next.Signature = ed25519.Sign(id.Key, append([]byte(nextSignedAs), s.Payload...))
	if _, err := next.open(id.Fingerprint, "dubai"); err != nil {
		t.Error("from a server with the next name of the product:", err)
	}
	s.Payload = []byte(strings.Replace(string(s.Payload), "x.example", "y.example", 1))
	if _, err := s.open(id.Fingerprint, "dubai"); err == nil {
		t.Error("a changed bundle was accepted")
	}
	newer := bundle(t)
	newer.Enforced["dns"] = conf.Tree{"magic": true}
	if err := newer.known(); err == nil {
		t.Error("a setting this software does not know was ignored")
	}
}

// A firewall with software from before entries had a uuid refuses parts that it does
// not know, so the uuids travel beside them.
func TestUuidsTravelApart(t *testing.T) {
	c := written(t, shared+"address nas value 10.0.0.1")
	model.Link(model.Config{}, &c)
	b, err := build(c, 1, "dubai")
	if err != nil {
		t.Fatal(err)
	}
	if j, _ := json.Marshal(b.Enforced); strings.Contains(string(j), "uuid") || len(b.EnforcedIDs) != 1 {
		t.Errorf("%s, and %v", j, b.EnforcedIDs)
	}
	got, _ := put(t, b, written(t, "system hostname x"), nil)
	if want := (*c.Central.Shared)[0].Config.Addresses[0].Uuid; *got.Addresses[0].Uuid != *want {
		t.Error("the firewall got another uuid")
	}
}

// A firewall that had an entry from before uuids, and the server it came from, both
// come to the same one. So a new name right after the update is understood.
func TestUuidsFromBeforeAgree(t *testing.T) {
	c := written(t, shared+"address nas value 10.0.0.1")
	model.Identify(&c)
	edge := written(t, "address nas value 10.0.0.1")
	model.Identify(&edge)
	if a, b := *(*c.Central.Shared)[0].Config.Addresses[0].Uuid, *edge.Addresses[0].Uuid; a != b {
		t.Errorf("%s at the server and %s at the firewall", a, b)
	}
}

// Names that the server exchanges are still the same entries for what a firewall has itself.
func TestExchangedNames(t *testing.T) {
	c := written(t, shared+"address a value 10.0.0.1", shared+"address b value 10.0.0.2")
	model.Link(model.Config{}, &c)
	b, err := build(c, 1, "dubai")
	if err != nil {
		t.Fatal(err)
	}
	edge, placed := put(t, b, written(t, "address mine type group member a"), nil)
	l := *(*c.Central.Shared)[0].Config
	l.Addresses[0].Name, l.Addresses[1].Name = "b", "a"
	if b, err = build(c, 2, "dubai"); err != nil {
		t.Fatal(err)
	}
	got, _ := put(t, b, edge, placed)
	model.Link(edge, &got) // as the engine does
	for _, x := range got.Addresses {
		if x.Name == "mine" && (*x.Members)[0] != "b" {
			t.Errorf("members %v", *x.Members)
		}
	}
}
