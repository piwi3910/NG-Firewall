package history

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func TestPoints(t *testing.T) {
	dir := t.TempDir()
	h := Open(dir)
	start := time.Unix(1_800_000_000, 0)
	h.Add(start, map[string]float64{"a": 10})
	h.Add(start.Add(5*time.Second), map[string]float64{"a": 20})
	if err := h.Save(); err != nil {
		t.Fatal(err)
	}
	h = Open(dir)
	// A step of a minute without measurements leaves a hole.
	now := start.Add(60 * time.Second)
	h.Add(now, map[string]float64{"a": 40, "b": 1234567})
	g := h.Read(Hour, now)
	a := g.Values["a"]
	n := len(a)
	if n != 360 || a[n-1] != 40 || a[n-2] != -1 || a[n-7] != 15 {
		t.Errorf("got %v", a[n-8:])
	}
	if b := g.Values["b"]; b[n-1] != 1235000 || b[n-7] != -1 {
		t.Errorf("got %v", b[n-8:])
	}
	// The average of a longer step goes on after the restart.
	if d := h.Read(Day, now).Values["a"]; math.Abs(d[len(d)-1]-23.33) > 0.01 {
		t.Errorf("got %v", d[len(d)-1])
	}
	// One turn of the ring later, the old points are gone.
	now = now.Add(time.Hour)
	h.Add(now, map[string]float64{"b": 1})
	if g := h.Read(Hour, now); g.Values["a"] != nil || g.Values["b"][0] != -1 || g.Values["b"][n-1] != 1 {
		t.Error("old points came back")
	}
	now = now.Add(40 * 24 * time.Hour)
	h.Add(now, map[string]float64{"b": 1})
	if len(h.c.Lines) != 1 {
		t.Error("an interface that is gone stays forever")
	}
}

func TestRounded(t *testing.T) {
	for in, want := range map[float64]float64{0: 0, 0.123456: 0.1235, 98765: 98770, 1: 1, 12.3456: 12.35} {
		if got := rounded(in); got != want {
			t.Errorf("%v became %v", in, got)
		}
	}
}

func TestLimits(t *testing.T) {
	h := Open(t.TempDir())
	now := time.Unix(1_800_000_000, 0)
	for i := range 1000 {
		h.Add(now, map[string]float64{fmt.Sprint(i): 1})
		h.Use(now, Usage{Devices: map[string]Traffic{fmt.Sprint(i): {int64(i), 1}}})
	}
	if len(h.c.Lines) > maxSeries {
		t.Errorf("%d series", len(h.c.Lines))
	}
	u := h.Used(Hour, now)
	if len(u.Devices) > 2*keep {
		t.Errorf("%d devices", len(u.Devices))
	}
	sum := int64(0)
	for _, x := range u.Devices {
		sum += x.Received
	}
	if sum != 999*1000/2 {
		t.Errorf("traffic got lost: %d", sum)
	}
	if top := Top(u.Devices, 2); fmt.Sprint(top) != "[999 998]" {
		t.Errorf("got %v", top)
	}
	if u := h.Used(Hour, now.Add(2*time.Hour)); len(u.Devices) != 0 {
		t.Error("the last hour has old traffic")
	}
	if u := h.Used(Day, now.Add(2*time.Hour)); len(u.Devices) == 0 {
		t.Error("the day forgot its traffic")
	}
}
