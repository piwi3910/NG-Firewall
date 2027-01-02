package conf

import (
	"reflect"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func full() model.Config {
	c := model.Config{
		System:     api.System{Hostname: "fw"},
		Interfaces: []api.Interface{{Name: "dsl", Type: api.InterfaceTypePppoe, Mode: api.InterfaceModeNone, Parent: model.Ptr("eth0"), Username: model.Ptr("me@isp"), Password: model.Ptr(`a "b" \c; {#}`), Mtu: model.Ptr(1492)}},
		Zones:      []api.Zone{{Name: "empty"}, {Name: "outside", Interfaces: []string{"dsl"}, Access: &[]api.ZoneAccess{api.ZoneAccessPing, api.ZoneAccessDns}}},
		Policies:   []api.Policy{{Name: "b", From: "outside", To: "empty", Action: api.PolicyActionDeny, Log: model.Ptr(true)}, {Name: "a", From: "empty", To: "outside", Action: api.PolicyActionAllow, Description: model.Ptr("two words")}},
		Dhcp: []api.DhcpServer{{Interface: "eth1", Start: "10.0.0.2", End: "10.0.0.9",
			Reservations: &[]api.Reservation{{Name: "nas", Mac: "02:00:00:00:00:01", Address: "10.0.0.3"}}}},
		Dns: api.Dns{Forwarders: []string{"9.9.9.9"}},
	}
	model.Normalize(&c)
	return c
}

func TestTextAndBack(t *testing.T) {
	want, err := ToTree(full())
	if err != nil {
		t.Fatal(err)
	}
	s, err := Block(want, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse("# a comment\n" + strings.ReplaceAll(s, "zone empty {", "zone empty { # note"))
	if err != nil {
		t.Fatalf("%v in\n%s", err, s)
	}
	c, err := FromTree(got)
	if err != nil {
		t.Fatal(err)
	}
	model.Normalize(&c)
	if !reflect.DeepEqual(c, full()) {
		t.Errorf("came back different:\n%+v\n%+v\nfrom\n%s", c, full(), s)
	}
}

func TestMistakesNameTheLine(t *testing.T) {
	for text, want := range map[string]string{
		"system {\n hostname fw;\n":               `line 2: "}" is missing`,
		"system {\n hostname fw\n}":               `line 3: expected ";"`,
		"system {\n hostnme fw;\n}":               `line 2: unknown word "hostnme"`,
		"zone a {\n}\nzone a {\n}":                `line 3: zone "a" is there twice`,
		"system {\n hostname a;\n hostname b;\n}": "line 3: hostname is there twice",
		"zone a {\n interface [ x y;\n}":          `line 2: interface: "]" is missing`,
		"interface x {\n mtu big;\n}":             `line 2: mtu: "big" is not a number`,
		"system {\n hostname \"fw;\n}":            "line 2: a quote is not closed",
		"}":                                       `line 1: unexpected "}"`,
		"policy {\n}":                             "the name of policy is missing",
	} {
		if _, err := Parse(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %s", text, err, want)
		}
	}
}

func TestNotes(t *testing.T) {
	tr := Tree{}
	for _, c := range [][]string{{"address", "my office", "value", "10.0.0.1"}, {"dns", "domain", "a.example"}, {"dns", "forwarder", "9.9.9.9"}} {
		if err := Set(tr, c); err != nil {
			t.Fatal(err)
		}
	}
	notes := map[string]string{PathWords([]string{"addresses", "my office"}): "one", PathWords([]string{"dns", "domain"}): "two"}
	for _, x := range []struct {
		path []string
		want string
	}{
		{nil, "address \"my office\" { # one\n"},
		{nil, "    forwarder 9.9.9.9;\n    domain a.example; # two\n"},
		{[]string{"dns"}, "domain a.example; # two\n"},
		{[]string{"dns", "domain"}, "domain a.example; # two\n"},
	} {
		got, err := BlockWith(tr, x.path, notes)
		if err != nil || !strings.Contains(got, x.want) {
			t.Errorf("%v: %q is missing in\n%s %v", x.path, x.want, got, err)
		}
		if x.path == nil {
			if _, err := Parse(got); err != nil {
				t.Error(err)
			}
		}
	}
}

func TestLinesInsideAWord(t *testing.T) {
	want := "a \\n \"b\"\nc\\"
	q := Quote(want)
	if strings.Contains(q, "\n") {
		t.Errorf("%q has a line break, which a command cannot have", q)
	}
	if ws, err := Split("x " + q); err != nil || len(ws) != 2 || ws[1] != want {
		t.Errorf("Split: %q, %v", ws, err)
	}
	if ts, err := tokens(q); err != nil || len(ts) != 1 || ts[0].text != want {
		t.Errorf("tokens: %+v, %v", ts, err)
	}
}

func TestMoveInside(t *testing.T) {
	tree := Tree{}
	for _, s := range []string{"quarantine rule a trigger dns action alert", "quarantine rule b trigger dns action alert", "quarantine rule c trigger dns action alert"} {
		if err := Set(tree, strings.Fields(s)); err != nil {
			t.Fatal(err)
		}
	}
	if err := Move(tree, strings.Fields("quarantine rule c before a")); err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, r := range tree["quarantine"].(Tree)["rules"].([]any) {
		got += r.(Tree)["name"].(string)
	}
	if got != "cab" {
		t.Error(got)
	}
	for _, s := range []string{"quarantine", "quarantine rule a before", "quarantine rule a before x", "quarantine override a before b", "quarantine nothing a before b", "policy x rule a before b"} {
		if Move(tree, strings.Fields(s)) == nil {
			t.Errorf("moved %s", s)
		}
	}
}
