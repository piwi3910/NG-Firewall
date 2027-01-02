package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestSnmp(t *testing.T) {
	c := publishing()
	c.Telemetry = &api.Telemetry{Snmp: &api.Snmp{
		Zones: &[]string{"inside"}, Sources: &[]string{"office"}, Location: model.Ptr("Rack 1"),
		Users: &[]api.SnmpUser{{Name: "mon", Password: model.Ptr("long$enough")}, {Name: "two", Password: model.Ptr("long$enough"), EncryptionPassword: model.Ptr("something-else")}},
	}}
	if r := Render(c, contents); len(r.Files[SnmpFile].Content) > 0 || strings.Contains(r.Ruleset(nil), "161") {
		t.Error("runs while it is off")
	}
	c.Telemetry.Snmp.Enabled = model.Ptr(true)
	r := Render(c, contents)
	f := r.Files[SnmpFile]
	for _, want := range []string{
		"createUser mon SHA-256 \"long$enough\" AES \"long$enough\"\nrouser mon priv -V firewall\n",
		`createUser two SHA-256 "long$enough" AES "something-else"`,
		"\nsysLocation Rack 1\n",
	} {
		if !strings.Contains(f.Content, want) {
			t.Errorf("%q is not in\n%s", want, f.Content)
		}
	}
	if f.Mode != 0o600 || strings.Contains(f.Content, "rocommunity") {
		t.Errorf("mode %o\n%s", f.Mode, f.Content)
	}
	if rules := r.Ruleset(nil); !strings.Contains(rules, `iifname { "lan0" } ip saddr @a4_office udp dport 161 accept`) || !strings.Contains(rules, "set a4_office {") {
		t.Error(rules)
	}
}

func TestFlowsNeedEveryPolicy(t *testing.T) {
	c := publishing()
	c.Policies = []api.Policy{{Name: "web", From: "inside", To: "outside", Action: "allow"}}
	const report = `log prefix "I web allow"`
	if strings.Contains(Ruleset(c, contents, nil), report) {
		t.Error("reports connections nobody asked for")
	}
	c.Telemetry = &api.Telemetry{FlowCollectors: &[]api.FlowCollector{{Name: "x", Host: "192.0.2.1"}}}
	if s := Ruleset(c, contents, nil); !strings.Contains(s, report) {
		t.Error(s)
	}
}
