package watchdog

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

func TestStartsInARow(t *testing.T) {
	var p past
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	boot := func(id string) time.Time { u := p.begin(id, now); p.Watching = true; return u }
	if !boot("a").IsZero() || len(p.Starts) != 0 {
		t.Error("the first start counts")
	}
	boot("a") // only the service started again
	p.Watching = false
	boot("b") // an orderly restart
	if len(p.Starts) != 0 {
		t.Errorf("%d starts count", len(p.Starts))
	}
	p.Reason = "The disk did not answer"
	for i, id := range []string{"c", "d", "e"} {
		now = now.Add(5 * time.Minute)
		if u := boot(id); u.IsZero() != (i < 2) {
			t.Errorf("after start %d, it pauses until %v", i+1, u)
		}
	}
	if p.Starts[0].Reason == "" || p.Starts[1].Reason != "" {
		t.Errorf("the reasons are wrong: %+v", p.Starts)
	}
	now = now.Add(2 * time.Hour)
	if u := boot("f"); !u.IsZero() {
		t.Error("old starts still count")
	}
}

// An update copies the running system, with the watchdog at work.
func TestStartOfACopy(t *testing.T) {
	root := t.TempDir()
	if err := Rest(root); err != nil {
		t.Fatal("without a watchdog:", err)
	}
	file := filepath.Join(root, "var/lib/kvguard-watchdog", pastFile)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	old := start{Time: time.Now().Add(-48 * time.Hour).UTC().Round(0), Reason: "The disk did not answer"}
	if err := store.WriteJSON(file, past{Boot: "a", Watching: true, Starts: []start{old}}); err != nil {
		t.Fatal(err)
	}
	if err := Rest(root); err != nil {
		t.Fatal(err)
	}
	var p past
	if err := store.ReadJSON(file, &p); err != nil {
		t.Fatal(err)
	}
	p.begin("b", time.Now())
	if len(p.Starts) != 1 || p.Starts[0] != old {
		t.Errorf("the planned start counts as a hang: %+v", p.Starts)
	}
}

func TestKennel(t *testing.T) {
	dir := t.TempDir()
	for n, id := range map[string]string{"watchdog0": software, "watchdog1": "SP5100 TCO timer"} {
		if err := os.MkdirAll(filepath.Join(dir, n), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n, "identity"), []byte(id+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if k := kennel(dir); len(k) != 2 || k[0].name != "watchdog1" || k[1].identity != software {
		t.Errorf("%+v", k)
	}
}

func TestVigil(t *testing.T) {
	stuck := make(chan struct{})
	hang := false
	v := vigil{limit: 20 * time.Millisecond, busy: map[string]chan error{}, began: map[string]time.Time{}, bad: map[string]time.Time{}, probes: []probe{
		{"the disk", func(context.Context) error {
			if hang {
				<-stuck
			}
			return nil
		}},
		{"systemd", func(context.Context) error { return nil }},
	}}
	now := time.Now()
	if what, _ := v.look(t.Context(), now); what != "" {
		t.Errorf("%s does not answer", what)
	}
	hang = true
	first := now.Add(time.Minute)
	for i := range 2 {
		what, since := v.look(t.Context(), first.Add(time.Duration(i)*time.Minute))
		if what != "the disk" || !since.Equal(first) {
			t.Errorf("%q since %v", what, since)
		}
	}
	hang = false
	close(stuck)
	time.Sleep(10 * time.Millisecond)
	v.look(t.Context(), now) // the old look ended
	if what, _ := v.look(t.Context(), now); what != "" {
		t.Errorf("%s still does not answer", what)
	}
}

func TestHangStatus(t *testing.T) {
	dir := t.TempDir()
	if s := hangStatus(dir, false); s.State != api.HangStatusStateOff {
		t.Error(s.State)
	}
	if s := hangStatus(dir, true); s.State != api.HangStatusStateStarting {
		t.Error(s.State)
	}
	Hang{Run: dir}.tell(report{State: api.HangStatusStateActive, Device: "x", Last: &start{Time: time.Now()}})
	if s := hangStatus(dir, true); s.State != api.HangStatusStateActive || *s.Hardware || *s.LastReason == "" {
		t.Errorf("%+v", s)
	}
}
