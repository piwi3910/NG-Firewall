package diag

import (
	"context"
	"strings"
	"testing"
)

func TestPortsReturnToTheFastPath(t *testing.T) {
	var ran []string
	r := Recorder{nft: func(_ context.Context, s string) error {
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
		if looks++; looks == 1 {
			return fast
		}
		return []string{"lan0"}
	}); got != "add wan0, delete wan0, add lan0" {
		t.Errorf("shaped in between: %s", got)
	}
	// Another recording still needs the port off.
	_ = r.pause(t.Context(), fast)
	if got := try(func() []string { return fast }); got != "" {
		t.Errorf("another recording runs: %s", got)
	}
}
