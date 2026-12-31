package history

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

// keep is how many devices, apps and destinations are told apart in each step.
// The smallest count as one.
const keep = 200

// Others stands for everything that is not told apart.
const Others = "*"

var usageSpans = [ranges]span{{300, 13}, {3600, 25}, {6 * 3600, 29}, {24 * 3600, 32}}

// Traffic is how much was received and sent, seen from the inside.
type Traffic struct{ Received, Sent int64 }

func (t Traffic) all() int64 { return t.Received + t.Sent }

// Usage is the traffic of each device, app and destination.
type Usage struct{ Devices, Apps, Destinations map[string]Traffic }

func (u *Usage) parts() []*map[string]Traffic {
	return []*map[string]Traffic{&u.Devices, &u.Apps, &u.Destinations}
}

type bucket struct {
	Slot int64
	Usage
}

// Use remembers who used the line since the last time.
func (h *History) Use(now time.Time, u Usage) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, s := range usageSpans {
		slot := now.Unix() / s.step
		b := &h.c.Usage[i][slot%s.slots]
		if b.Slot != slot {
			*b = bucket{Slot: slot}
		}
		add(&b.Usage, u)
		for _, m := range b.parts() {
			shrink(*m)
		}
	}
}

func add(to *Usage, u Usage) {
	from := u.parts()
	for i, m := range to.parts() {
		if *m == nil {
			*m = map[string]Traffic{}
		}
		for k, v := range *from[i] {
			old := (*m)[k]
			(*m)[k] = Traffic{old.Received + v.Received, old.Sent + v.Sent}
		}
	}
}

// shrink puts the smallest together once there are twice as many as we keep.
func shrink(m map[string]Traffic) {
	if len(m) <= 2*keep {
		return
	}
	rest := m[Others]
	delete(m, Others)
	keys := slices.SortedFunc(maps.Keys(m), func(a, b string) int { return cmp.Compare(m[b].all(), m[a].all()) })
	for _, k := range keys[keep:] {
		rest.Received, rest.Sent = rest.Received+m[k].Received, rest.Sent+m[k].Sent
		delete(m, k)
	}
	m[Others] = rest
}

// Used sums up a range until now.
func (h *History) Used(r Range, now time.Time) Usage {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := usageSpans[r]
	slot := now.Unix() / s.step
	var out Usage
	add(&out, Usage{}) // the maps
	for _, b := range h.c.Usage[r] {
		if b.Slot > slot-s.slots && b.Slot <= slot {
			add(&out, b.Usage)
		}
	}
	return out
}

// Top returns the names with the most traffic, without the rest.
func Top(m map[string]Traffic, n int) []string {
	keys := slices.DeleteFunc(slices.Collect(maps.Keys(m)), func(k string) bool { return k == Others || m[k].all() == 0 })
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(m[b].all(), m[a].all()), cmp.Compare(a, b)) })
	return keys[:min(n, len(keys))]
}
