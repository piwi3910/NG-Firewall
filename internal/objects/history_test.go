package objects

import (
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

func TestSince(t *testing.T) {
	rs := func(l ...string) (out []ipset.Range) {
		for _, v := range l {
			r, _ := ipset.Parse(v)
			out = append(out, r)
		}
		return ipset.Merge(out)
	}
	m := &Manager{objects: map[string]*live{"feed": {}}}
	l, start := m.objects["feed"], time.Now()
	for i, now := range [][]ipset.Range{rs("192.0.2.1"), rs("192.0.2.1", "192.0.2.9"), rs("192.0.2.1", "192.0.2.9", "192.0.2.20"), rs("192.0.2.1", "192.0.2.20")} {
		at := start.Add(time.Duration(i) * time.Hour)
		l.gained(now, at)
		l.ranges, l.updated = now, at
	}
	if s := m.Since("feed", rs("192.0.2.1")[0]); !s.IsZero() {
		t.Error("from the first download", s)
	}
	if s := m.Since("feed", rs("192.0.2.20")[0]); !s.Equal(start.Add(2 * time.Hour)) {
		t.Error(s)
	}
	if s := m.Since("feed", rs("192.0.2.9")[0]); !s.IsZero() || len(l.batches) != 1 {
		t.Error("what the feed lost is still there", s, l.batches)
	}
}
