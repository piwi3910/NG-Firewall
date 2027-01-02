package spanning

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Real bridges are in test/spanning.

func TestPort(t *testing.T) {
	p := port(map[string]string{"port": "eth2", "enabled": "yes", "role": "Alternate", "state": "discarding", "oper-edge-port": "no", "send-rstp": "no", "external-port-cost": "20000", "designated-bridge": "8.00A.00:1B:0C:00:00:01"})
	if p.Role != api.SpanningTreePortRoleAlternate || p.State != api.SpanningTreePortStateDiscarding || model.Int(p.Cost) != 20000 || *p.Neighbor != api.SpanningTreePortNeighborStp || model.Str(p.DesignatedBridge) != "32778/00:1b:0c:00:00:01" {
		t.Errorf("got %+v", p)
	}
	if p = port(map[string]string{"port": "eth3", "enabled": "no", "role": "Disabled", "state": "discarding"}); p.State != api.SpanningTreePortStateDisabled || p.Neighbor != nil {
		t.Errorf("without a link: %+v", p)
	}
}

// Ports that nobody configured belong to containers.
func TestPortOf(t *testing.T) {
	b := Bridge{Ports: []Port{{Name: "wlan0"}, {Name: "eth2", Edge: true}}}
	if p := b.port("wlan0.sta1"); p.Guard || p.Edge {
		t.Errorf("a client of the access point: %+v", p)
	}
	if p := b.port("veth12"); !p.Guard || !p.Edge {
		t.Errorf("a container: %+v", p)
	}
}

func TestGuard(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	var ran []string
	s := &service{sys: t.TempDir(), shutFor: 5 * time.Minute, shut: map[string]time.Time{}, now: func() time.Time { return now }}
	s.call = func(name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	flags := func(v string) {
		_ = os.MkdirAll(filepath.Join(s.sys, "eth2"), 0o755)
		if err := os.WriteFile(filepath.Join(s.sys, "eth2", "flags"), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b := Bridge{Name: "lab", Ports: []Port{{Name: "eth2", Guard: true}}}
	down := map[string]string{"port": "eth2", "enabled": "no", "bpdu-guard-error": "yes"}
	flags("0x1002")
	if p := s.guard(b, down); p.State != api.SpanningTreePortStateGuarded || !p.Until.Equal(now.Add(5*time.Minute)) {
		t.Errorf("got %+v", p)
	}
	// After a restart of mstpd, which knows nothing of it any more.
	down["bpdu-guard-error"] = "no"
	now = now.Add(4 * time.Minute)
	if p := s.guard(b, down); p.State != api.SpanningTreePortStateGuarded || ran != nil {
		t.Errorf("got %+v after %v", p, ran)
	}
	now = now.Add(time.Minute)
	if s.guard(b, down); !slices.Equal(ran, []string{"ip link set eth2 up"}) || len(s.shut) != 0 {
		t.Errorf("ran %v, still shut %v", ran, s.shut)
	}
	// A port that the configuration keeps down stays down.
	s.shut["eth2"], ran = now.Add(-time.Hour), nil
	b.Ports[0].Off = true
	if s.guard(b, down); ran != nil || len(s.shut) != 0 {
		t.Errorf("ran %v, still shut %v", ran, s.shut)
	}
}
