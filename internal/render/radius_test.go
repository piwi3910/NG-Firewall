package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestRadius(t *testing.T) {
	past := model.Ptr("2020-01-01T00:00:00Z")
	c := model.Config{
		Zones:         []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Users:         []api.User{{Name: "gone", Disabled: model.Ptr(true)}},
		Radius:        &api.Radius{Enabled: model.Ptr(true), From: &[]string{"inside"}},
		RadiusClients: &[]api.RadiusClient{{Name: "ap", Address: "192.168.1.10", Secret: model.Ptr("test-secret-of-ap")}, {Name: "six", Address: "2001:db8::/64", Secret: model.Ptr("test-secret-of-six")}},
		NetworkAccounts: &[]api.NetworkAccount{
			{Name: "anna", Password: model.Ptr("password"), Vlan: model.Ptr(20)},
			{Name: "off", Password: model.Ptr("password"), Disabled: model.Ptr(true)},
			{Name: "ended", Password: model.Ptr("password"), Expires: past},
			{Name: "of-gone", Password: model.Ptr("password"), User: model.Ptr("gone")},
		},
		Devices: []api.Device{
			{Name: "printer", Macs: &[]string{"00-11-22-AA-BB-CC"}, Admit: model.Ptr(true)},
			{Name: "laptop", Macs: &[]string{"00:11:22:aa:bb:cd"}},
		},
	}
	r := Render(c, objects.Contents{})
	accounts, devices, conf := r.Files[RadiusAccounts].Content, r.Files[RadiusDevices].Content, r.Files[RadiusConf].Content
	// The known hash of "password".
	if !strings.Contains(accounts, `"anna" NT-Password := 0x8846f7eaee8fb117ad06bdd830b7586c`) || !strings.Contains(accounts, `Tunnel-Private-Group-Id = "20"`) || strings.Count(accounts, "NT-Password") != 1 {
		t.Error(accounts)
	}
	if !strings.Contains(devices, `"001122aabbcc" Auth-Type := Accept`) || strings.Count(devices, "Accept") != 1 {
		t.Error(devices)
	}
	if !strings.Contains(conf, "secret = 'test-secret-of-ap'") || !strings.Contains(conf, "port = 1813") || strings.Contains(conf, "%!") || strings.Contains(conf, "%%") {
		t.Error(conf)
	}
	for _, f := range []string{RadiusConf, RadiusAccounts, RadiusDevices} {
		if r.Files[f].Mode != 0o600 {
			t.Error(f, "can be read by others")
		}
	}
	rules := Ruleset(c, objects.Contents{}, nil)
	for _, want := range []string{`iifname { "lan0" } ip saddr 192.168.1.10/32 udp dport { 1812, 1813 } accept`, `iifname { "lan0" } ip6 saddr 2001:db8::/64 udp`} {
		if !strings.Contains(rules, want) {
			t.Errorf("no %q in\n%s", want, rules)
		}
	}
	c.Radius.Enabled = nil
	if r := Render(c, objects.Contents{}); r.Files[RadiusConf].Content != "" || strings.Contains(Ruleset(c, objects.Contents{}, nil), "1812") {
		t.Error("something is left when it is off")
	}
}
