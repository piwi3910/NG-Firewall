package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/assistant"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/incident"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestDependencies(t *testing.T) {
	p := func(s string) *string { return &s }
	c := model.Config{
		Interfaces: []api.Interface{
			{Name: "wan0", Type: api.InterfaceTypeEthernet}, {Name: "lan0", Type: api.InterfaceTypeEthernet},
			{Name: "guest", Type: api.InterfaceTypeVlan, Parent: p("lan0")}, {Name: "wg0", Type: api.InterfaceTypeWireguard},
		},
		Monitors: &[]api.Monitor{{Name: "site", Type: api.MonitorTypeHttp, Target: "https://example.com/x"}, {Name: "nas", Type: api.MonitorTypePing, Target: "nas"}, {Name: "ap", Type: api.MonitorTypePing, Target: "192.168.2.9"}},
	}
	devices := []api.DeviceStatus{
		{Mac: p("AA:00:00:00:00:01"), Addresses: []string{"192.168.1.5"}, Hostname: p("NAS"), Interface: p("lan0")},
		// Anybody can take a name that is in use.
		{Mac: p("aa:00:00:00:00:02"), Addresses: []string{"192.168.1.6"}, Hostname: p("nas"), Interface: p("lan0")},
	}
	equipment := []api.MapEquipment{{Id: "s1", Name: "switch", Root: p("lan0"), Devices: []string{"aa:00:00:00:00:01"}}}
	g := dependencies(c, []string{"wan0"}, devices, equipment, func(a string) (string, string) {
		if strings.HasPrefix(a, "192.168.2.") {
			return "guest", ""
		}
		return "", ""
	})
	for a, b := range map[string]string{
		incident.Internet: "interface:wan0", "interface:guest": "interface:lan0", "interface:wg0": incident.Internet, "monitor:site": incident.Internet,
		"monitor:nas": "device:aa:00:00:00:00:01", "device:aa:00:00:00:00:01": "equipment:s1", "equipment:s1": "interface:lan0", "device:aa:00:00:00:00:02": "interface:lan0", "monitor:ap": "interface:guest",
	} {
		if !slices.Equal(g.Needs[a], []string{b}) {
			t.Errorf("%s needs %v and not %s", a, g.Needs[a], b)
		}
	}
}

func TestIncidents(t *testing.T) {
	s, net, local := newServer(t)
	a := assistant.New(t.TempDir())
	a.Attach(s.engine)
	s.UseAssistant(a)
	m := incident.New(t.TempDir())
	s.UseIncidents(m)
	m.Publish = func(string, string, string) {}
	m.Follow(model.Config{Incidents: &api.Incidents{Enabled: model.Ptr(true)}})
	done := make(chan struct{})
	defer close(done)
	go m.Run(done)
	m.Event(events.Event{Time: time.Now(), Kind: "line-down", Name: "wan0", Text: "The line does not work"})
	var id string
	for id == "" {
		if l := m.Status().Incidents; len(l) > 0 {
			id = l[0].Id
		}
	}
	net.do("GET", "/status/incidents", "", "", 401)
	net.do("POST", "/status/incidents/"+id+"/analysis", "", "", 401)
	local.do("GET", "/status/incidents", "", "", 200)
	local.do("PUT", "/status/incidents/"+id+"/verdict", "", `{"verdict":"maybe"}`, 422)
	local.do("PUT", "/status/incidents/"+id+"/verdict", "", `{"verdict":"real"}`, 204)
	local.do("PUT", "/status/incidents/nothing/verdict", "", `{"verdict":"real"}`, 404)
	local.do("POST", "/status/incidents/nothing/analysis", "", "", 404)
	local.do("POST", "/status/incidents/"+id+"/analysis", "", "", 409) // the assistant is off
	if needs["AnalyzeIncident"] != model.Manage {
		t.Error("who may not use the assistant can send it an incident")
	}
	if v := m.Status().Incidents[0].Verdict; v == nil || *v != api.IncidentVerdictReal {
		t.Error("the verdict is lost")
	}
}
