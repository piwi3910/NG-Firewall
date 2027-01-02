package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestTelemetryChecks(t *testing.T) {
	tests := map[string]struct {
		change func(t *api.Telemetry)
		want   string // path of the only problem, or nothing
	}{
		"valid":                 {func(*api.Telemetry) {}, ""},
		"host":                  {func(t *api.Telemetry) { (*t.LogServers)[0].Host = "a b" }, "telemetry logServers siem host"},
		"no host":               {func(t *api.Telemetry) { (*t.FlowCollectors)[0].Host = "" }, "telemetry flowCollectors ntop host"},
		"port":                  {func(t *api.Telemetry) { (*t.FlowCollectors)[0].Port = Ptr(70000) }, "telemetry flowCollectors ntop port"},
		"protocol":              {func(t *api.Telemetry) { (*t.LogServers)[0].Protocol = "ssl" }, "telemetry logServers siem protocol"},
		"format":                {func(t *api.Telemetry) { (*t.LogServers)[0].Format = Ptr(api.LogServerFormat("xml")) }, "telemetry logServers siem format"},
		"header":                {func(t *api.Telemetry) { (*t.LogServers)[0].Header = Ptr(api.LogServerHeader("x")) }, "telemetry logServers siem header"},
		"framing":               {func(t *api.Telemetry) { (*t.LogServers)[0].Framing = Ptr(api.LogServerFraming("x")) }, "telemetry logServers siem framing"},
		"kind":                  {func(t *api.Telemetry) { (*t.LogServers)[0].Kinds = &[]api.LogKind{"all"} }, "telemetry logServers siem kinds"},
		"certificate":           {func(t *api.Telemetry) { (*t.LogServers)[0].Certificate = Ptr("x") }, "telemetry logServers siem certificate"},
		"twice":                 {func(t *api.Telemetry) { *t.LogServers = append(*t.LogServers, (*t.LogServers)[0]) }, "telemetry logServers siem"},
		"no address":            {func(t *api.Telemetry) { t.OpenTelemetry.Url = nil }, "telemetry openTelemetry url"},
		"password in address":   {func(t *api.Telemetry) { t.OpenTelemetry.Url = Ptr("https://a:b@example.com") }, "telemetry openTelemetry url"},
		"key in the clear":      {func(t *api.Telemetry) { t.OpenTelemetry.Url = Ptr("http://example.com:4318") }, "telemetry openTelemetry url"},
		"whole address":         {func(t *api.Telemetry) { t.OpenTelemetry.Url = Ptr("https://example.com/v1/metrics") }, "telemetry openTelemetry url"},
		"nothing to send":       {func(t *api.Telemetry) { t.OpenTelemetry.NoMetrics = Ptr(true) }, "telemetry openTelemetry logs"},
		"zone":                  {func(t *api.Telemetry) { t.Snmp.Zones = &[]string{"nowhere"} }, "telemetry snmp zones"},
		"no zone":               {func(t *api.Telemetry) { t.Snmp.Zones = nil }, "telemetry snmp zones"},
		"nobody may ask":        {func(t *api.Telemetry) { t.Snmp.Users = nil }, "telemetry snmp users"},
		"off needs nothing":     {func(t *api.Telemetry) { t.Snmp = &api.Snmp{} }, ""},
		"short password":        {func(t *api.Telemetry) { (*t.Snmp.Users)[0].Password = Ptr("short") }, "telemetry snmp users mon password"},
		"no password":           {func(t *api.Telemetry) { (*t.Snmp.Users)[0].Password = nil }, "telemetry snmp users mon password"},
		"password with a quote": {func(t *api.Telemetry) { (*t.Snmp.Users)[0].Password = Ptr(`long" AES "enough`) }, "telemetry snmp users mon password"},
		"community with space":  {func(t *api.Telemetry) { t.Snmp.Community = Ptr("a b") }, "telemetry snmp community"},
	}
	for name, x := range tests {
		t.Run(name, func(t *testing.T) {
			tele := api.Telemetry{
				LogServers:     &[]api.LogServer{{Name: "siem", Host: "logs.example.com", Protocol: "tls"}},
				FlowCollectors: &[]api.FlowCollector{{Name: "ntop", Host: "2001:db8::1"}},
				OpenTelemetry:  &api.OpenTelemetry{Enabled: Ptr(true), Url: Ptr("https://example.com:4318"), Authorization: Ptr("Bearer x")},
				Snmp:           &api.Snmp{Enabled: Ptr(true), Zones: &[]string{"inside"}, Users: &[]api.SnmpUser{{Name: "mon", Password: Ptr("long$enough")}}},
			}
			x.change(&tele)
			v := &checker{c: Config{Zones: []api.Zone{{Name: "inside"}}, Telemetry: &tele}}
			v.telemetry()
			var got []string
			for _, p := range v.problems {
				got = append(got, strings.Join(p.Path, " "))
			}
			got = slices.Compact(got)
			if strings.Join(got, ",") != x.want {
				t.Errorf("got %v, want %q", v.problems, x.want)
			}
		})
	}
}

func TestFollowsConnections(t *testing.T) {
	for name, x := range map[string]struct {
		t    *api.Telemetry
		want bool
	}{
		"absent":        {nil, false},
		"usual log":     {&api.Telemetry{LogServers: &[]api.LogServer{{}}}, false},
		"collector":     {&api.Telemetry{FlowCollectors: &[]api.FlowCollector{{}}}, true},
		"collector off": {&api.Telemetry{FlowCollectors: &[]api.FlowCollector{{Disabled: Ptr(true)}}}, false},
		"asked for":     {&api.Telemetry{LogServers: &[]api.LogServer{{Kinds: &[]api.LogKind{"connection"}}}}, true},
	} {
		if FollowsConnections(Config{Telemetry: x.t}) != x.want {
			t.Error(name)
		}
	}
}

func TestSnmpInVrf(t *testing.T) {
	v := &checker{c: Config{
		Zones:     []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "lab", Interfaces: []string{"lab0"}}},
		Vrfs:      &[]api.Vrf{{Name: "blue", Interfaces: []string{"lab0"}}},
		Telemetry: &api.Telemetry{Snmp: &api.Snmp{Enabled: Ptr(true), Zones: &[]string{"inside"}}},
	}}
	if v.vrfServices(); len(v.problems) != 0 {
		t.Errorf("refused: %v", v.problems)
	}
	v.c.Telemetry.Snmp.Zones = &[]string{"lab"}
	if v.vrfServices(); len(v.problems) != 1 {
		t.Errorf("got %v", v.problems)
	}
}
