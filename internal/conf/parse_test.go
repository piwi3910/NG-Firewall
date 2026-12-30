package conf_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/conf"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func full() model.Config {
	c := model.Config{
		System:     api.System{Hostname: "fw"},
		Interfaces: []api.Interface{{Name: "dsl", Type: api.Pppoe, Mode: api.InterfaceModeNone, Parent: model.Ptr("eth0"), Username: model.Ptr("me@isp"), Password: model.Ptr(`a "b" \c; {#}`), Mtu: model.Ptr(1492)}},
		Zones:      []api.Zone{{Name: "empty"}, {Name: "outside", Interfaces: []string{"dsl"}, Access: &[]api.ZoneAccess{api.ZoneAccessPing, api.ZoneAccessDns}}},
		Policies:   []api.Policy{{Name: "b", From: "outside", To: "empty", Action: api.Deny, Log: model.Ptr(true)}, {Name: "a", From: "empty", To: "outside", Action: api.Allow, Description: model.Ptr("two words")}},
		Dhcp: []api.DhcpServer{{Interface: "eth1", Start: "10.0.0.2", End: "10.0.0.9",
			Reservations: &[]api.Reservation{{Name: "nas", Mac: "02:00:00:00:00:01", Address: "10.0.0.3"}}}},
		Dns: api.Dns{Forwarders: []string{"9.9.9.9"}},
	}
	model.Normalize(&c)
	return c
}

func TestTextAndBack(t *testing.T) {
	want, err := conf.ToTree(full())
	if err != nil {
		t.Fatal(err)
	}
	s, err := conf.Block(want, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := conf.Parse("# a comment\n" + strings.ReplaceAll(s, "zone empty {", "zone empty { # note"))
	if err != nil {
		t.Fatalf("%v in\n%s", err, s)
	}
	c, err := conf.FromTree(got)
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
		if _, err := conf.Parse(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %s", text, err, want)
		}
	}
}
