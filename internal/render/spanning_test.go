package render_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/spanning"
)

const bridgeBase = `
interface eth4 type ethernet mode none
interface eth5 type ethernet mode none
interface lab type bridge mode static address 10.50.0.1/24 member eth4 member eth5
`

func trees(t *testing.T, r render.Rendered) []spanning.Bridge {
	t.Helper()
	runs := slices.ContainsFunc(r.Units, func(u render.Unit) bool { return u.Name == render.SpanningUnit })
	f, ok := r.Files[render.SpanningFile]
	if runs != ok {
		t.Fatalf("the unit runs: %v, and has a file: %v", runs, ok)
	}
	var out []spanning.Bridge
	if ok {
		if err := json.Unmarshal([]byte(f.Content), &out); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestSpanningTree(t *testing.T) {
	r := result(t, bridgeBase)
	if got := trees(t, r); got != nil || !slices.Contains(r.Ports, "eth4") {
		t.Errorf("a bridge that is older than the setting has %v, and the fast path %v", got, r.Ports)
	}
	r = result(t, bridgeBase+"interface lab spanning-tree protocol rstp edge-port eth4 bpdu-guard eth4 root-guard eth5\ninterface eth5 disabled")
	want := []spanning.Bridge{{Name: "lab", Protocol: "rstp", Priority: 61440, Ports: []spanning.Port{{Name: "eth4", Edge: true, Guard: true}, {Name: "eth5", NoRoot: true, Off: true}}}}
	if got := trees(t, r); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if !slices.Contains(r.Ports, "eth1") || slices.Contains(r.Ports, "eth4") || slices.Contains(r.Ports, "eth5") {
		t.Errorf("fast path on %v", r.Ports)
	}
	// Each site of a network over EVPN has a tree of its own.
	got := trees(t, result(t, evpnBase+"interface office spanning-tree protocol stp priority 0", "10.66.0.0/16"))
	if len(got) != 1 || got[0].Priority != 0 || got[0].Protocol != "stp" || !got[0].Ports[1].Silent || got[0].Ports[0].Silent {
		t.Errorf("got %+v", got)
	}
}

// Both members of a cluster join the same networks.
func TestSpanningTreeInCluster(t *testing.T) {
	const cluster = bridgeBase + "interface ha0 type ethernet mode none ipv6-mode off\ncluster link ha0 secret abcdefghijklmnopqrstuvwxyz012345\ncluster member fw-1 key one\ncluster member fw-2 key two\n"
	if got := trees(t, render.Render(config(t, cluster), nil)); len(got) != 1 || got[0].Protocol != "rstp" {
		t.Errorf("got %+v", got)
	}
	c := config(t, cluster+"interface lab spanning-tree protocol off")
	if !slices.ContainsFunc(model.Validate(c), func(p api.Problem) bool { return strings.Join(p.Path, " ") == "interfaces lab spanningTree protocol" }) {
		t.Error("it can be off")
	}
}

func TestSpanningTreeProblems(t *testing.T) {
	for commands, want := range map[string]string{
		"interface eth1 spanning-tree protocol rstp":                                "interfaces eth1 spanningTree",
		"interface lab spanning-tree bpdu-guard eth4":                               "interfaces lab spanningTree protocol",
		"interface lab spanning-tree protocol rstp priority 100":                    "interfaces lab spanningTree priority",
		"interface lab spanning-tree protocol rstp edge-port eth1":                  "interfaces lab spanningTree edgePorts",
		"interface lab spanning-tree protocol rstp bpdu-guard eth4 root-guard eth4": "interfaces lab spanningTree rootGuard",
	} {
		var got []string
		for _, p := range model.Validate(config(t, bridgeBase+commands)) {
			got = append(got, strings.Join(p.Path, " "))
		}
		if !slices.Contains(got, want) {
			t.Errorf("%s\nshould be a problem at %q, got %q", commands, want, got)
		}
	}
}
