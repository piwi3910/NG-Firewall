package diag

import (
	"context"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestPortsReturnToTheFastPath(t *testing.T) {
	var ran []string
	fresh, closed := 0, false
	r := Recorder{nft: func(_ context.Context, s string) error {
		if s == render.FastPathFresh() {
			fresh++
			closed = true
		}
		if s == render.FastPathOpen() {
			closed = false
		} else if strings.HasPrefix(s, "add") && !closed {
			t.Error("a port came back while connections could use the others")
		}
		verb, _, _ := strings.Cut(s, " ")
		for _, p := range []string{"wan0", "lan0"} {
			if strings.Contains(s, `"`+p+`"`) {
				ran = append(ran, verb+" "+p)
			}
		}
		return nil
	}}
	fast := []string{"wan0", "lan0"}
	try := func(allowed func() []string) string {
		if err := r.pause(t.Context(), []string{"wan0", "lan0"}); err != nil {
			t.Fatal(err)
		}
		ran = nil
		r.resume([]string{"wan0", "lan0"}, allowed)
		return strings.Join(ran, ", ")
	}
	if got := try(func() []string { return fast }); got != "add wan0, add lan0" {
		t.Errorf("without a change: %s", got)
	}
	// wan0 was shaped during the recording.
	if got := try(func() []string { return []string{"lan0"} }); got != "add lan0" {
		t.Errorf("after shaping wan0: %s", got)
	}
	// It is shaped just when the port returns.
	looks := 0
	if got := try(func() []string {
		if looks++; looks <= 2 {
			return fast
		}
		return []string{"lan0"}
	}); got != "add wan0, delete wan0, add lan0" {
		t.Errorf("shaped in between: %s", got)
	}
	// Connections must not go on as they were when the ports come back.
	if fresh != 3 || closed {
		t.Errorf("the fast path was emptied %d times, closed: %v", fresh, closed)
	}
	// Another recording still needs the port off.
	_ = r.pause(t.Context(), fast)
	if got := try(func() []string { return fast }); got != "" {
		t.Errorf("another recording runs: %s", got)
	}
	if fresh != 3 {
		t.Error("the fast path was emptied during another recording")
	}
}
