package model

import (
	"fmt"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// ready is a network without other problems.
func ready() Config {
	c := network()
	c.System.Hostname = "fw"
	c.Zones[1].Access = &[]api.ZoneAccess{"https"}
	return c
}

func TestBandwidthMarks(t *testing.T) {
	c := ready()
	var all []api.Bandwidth
	for i := range maxBandwidths + 1 {
		all = append(all, api.Bandwidth{Name: fmt.Sprintf("b%d", i), UploadMbit: ptr(1)})
	}
	c.Bandwidths = &all
	seen := map[uint32]bool{0: true, BandwidthAgain: true}
	for _, b := range all[:maxBandwidths] {
		m := PolicyBandwidth(c, api.Policy{Bandwidth: &b.Name})
		if seen[m] || m&^BandwidthMask != 0 || BandwidthOfMark(c, m|0x12000abc) != b.Name {
			t.Errorf("%s has the mark %#x", b.Name, m)
		}
		seen[m] = true
	}
	if m := PolicyBandwidth(c, api.Policy{Bandwidth: ptr("b30")}); m != 0 {
		t.Errorf("one too many has the mark %#x", m)
	}
	if p := Validate(c); len(p) != 1 || !strings.Contains(p[0].Message, "30") {
		t.Error(p)
	}
}

func TestBandwidthProblems(t *testing.T) {
	fast := &[]api.Bandwidth{{Name: "fast", DownloadMbit: ptr(10)}}
	for want, p := range map[string]api.Policy{
		"":               {From: "inside", To: "outside", Action: "allow", Bandwidth: ptr("fast")},
		"does nothing":   {From: "inside", To: "outside", Action: "continue"},
		"refused":        {From: "inside", To: "outside", Action: "deny", Bandwidth: ptr("fast")},
		"no bandwidth":   {From: "inside", To: "outside", Action: "allow", Bandwidth: ptr("other")},
		"itself":         {From: "inside", To: Firewall, Action: "allow", Bandwidth: ptr("fast")},
		"not a priority": {From: "inside", To: "outside", Action: "allow", Dscp: &[]api.Dscp{"cs9"}},
	} {
		c := ready()
		c.Bandwidths, p.Name = fast, "x"
		c.Policies = []api.Policy{p}
		got := Validate(c)
		if want == "" && len(got) > 0 || want != "" && (len(got) != 1 || !strings.Contains(got[0].Message, want)) {
			t.Errorf("%q: %v", want, got)
		}
	}
	c := ready()
	c.Bandwidths = &[]api.Bandwidth{{Name: "empty"}}
	if got := Validate(c); len(got) != 1 {
		t.Error(got)
	}
}
