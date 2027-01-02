package render_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestAcceleration(t *testing.T) {
	off := result(t, sites("dubai")+steered)
	if _, ok := off.Files[render.AccelerateFile]; ok {
		t.Error("the proxy runs without being asked")
	}
	has(t, off.Ruleset(nil), "ip dscp 59 drop")
	lacks(t, off.Ruleset(nil), "sdw0-fast", "accelerated_sites")
	loads(t, off.Ruleset(nil))

	r := result(t, sites("dubai")+steered+"\nsdwan acceleration enabled except-address partners except-service https\n")
	var s accelerate.Settings
	if err := json.Unmarshal([]byte(r.Files[render.AccelerateFile].Content), &s); err != nil {
		t.Fatal(err)
	}
	// Two lines here to two of hq, one of hq2 and one of ghent, less the pair
	// where neither side has an address.
	if len(s.Peers) != 7 || !s.Compress || s.Peers[0].Mark == 0 {
		t.Errorf("got %+v", s)
	}
	for _, u := range r.Units {
		if u.Name == render.AccelerateUnit && !u.Leader {
			t.Error("both members of a cluster accelerate")
		}
	}
	r.Steering.Accelerated = []string{"hq", "ghent"}
	rules := r.Ruleset([]string{"eth0"})
	has(t, rules, `iifname "sdw0-fast" accept`, "ct mark and 0x808000 == 0 ", "ip daddr @a4_partners return",
		`ip daddr { 10.3.0.0/16 } fib daddr . mark oifname "sdw0-1-1" ct mark set ct mark or 0x800000`,
		`fib daddr . mark oifname { "sdw1-1-1", "sdw1-1-2", "sdw1-2-1", "sdw1-2-2" } ct mark set`)
	if a, b := strings.Index(rules, "chain route_mark"), strings.Index(rules, "chain accelerate {"); a < 0 || b < 0 {
		t.Error("a chain is missing")
	}
	loads(t, r.Ruleset(nil))
	loads(t, r.Ruleset(nil), render.SteerScript(config(t, sites("dubai")+steered+"\nsdwan acceleration enabled\n"), render.Steering{Accelerated: []string{"ghent"}}))
}
