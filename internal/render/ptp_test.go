package render

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ptp"
)

func TestPTP(t *testing.T) {
	c := timeConfig()
	if r := Render(c, objects.Contents{}); r.Files[PTPFile].Content != "" || strings.Contains(r.Ruleset(nil), "319") {
		t.Error("PTP runs without being asked for")
	}
	for _, n := range []string{"eth2", "eth3", "eth4"} {
		c.Interfaces = append(c.Interfaces, api.Interface{Name: n, Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeDhcp})
	}
	*c.TimeSources = append(*c.TimeSources, api.TimeSource{Name: "studio", Type: api.TimeSourceTypePtp, Interface: model.Ptr("eth2"), Domain: model.Ptr(3), Delay: model.Ptr(api.PtpDelayPeerToPeer)})
	c.PtpServers = &[]api.PtpServer{{Interface: "eth1", PerSecond: model.Ptr(8), Priority: model.Ptr(0)}, {Interface: "eth3", Transport: model.Ptr(api.PtpTransportEthernet)}, {Interface: "eth4", Disabled: model.Ptr(true)}}
	r := Render(c, objects.Contents{})
	var got []ptp.Port
	if err := json.Unmarshal([]byte(r.Files[PTPFile].Content), &got); err != nil {
		t.Fatal(err)
	}
	want := []ptp.Port{
		{Interface: "eth2", Name: "studio", Socket: ChronyRun + "/kvguard-studio.sock", Domain: 3, Transport: "ipv4", Neighbors: true},
		{Interface: "eth1", PerSecond: 8, Priority: 0, Transport: "ipv4"},
		{Interface: "eth3", PerSecond: 1, Priority: 128, Transport: "ethernet"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	contains(t, r.Files[ChronyFile].Content, "refclock SOCK "+ChronyRun+"/kvguard-studio.sock ")
	rules := r.Ruleset(nil)
	contains(t, rules, "udp dport { 319, 320 } accept")
	for _, l := range strings.Split(rules, "\n") {
		if strings.Contains(l, "319") && (!strings.Contains(l, "eth1") || !strings.Contains(l, "eth2") || strings.Contains(l, "eth3") || strings.Contains(l, "eth4")) {
			t.Errorf("open on the wrong interfaces: %s", l)
		}
	}
}
