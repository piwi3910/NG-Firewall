package objects

import (
	"errors"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// maxBatches limits how many downloads are remembered by themselves. Older ones
// become one.
const maxBatches = 100

// ErrTooSoon is returned for a list whose maker wants fewer downloads.
var ErrTooSoon = errors.New("its maker allows no more downloads for now")

// batch is what one download added to a feed. What the first one brought is in none.
type batch struct {
	At     time.Time
	Ranges []ipset.Range
}

type savedBatch struct {
	At     time.Time `json:"at"`
	Ranges []string  `json:"ranges"`
}

// gained notes what a feed has now that it did not have before. Entries that it
// lost are forgotten. The caller holds the lock.
func (l *live) gained(now []ipset.Range, at time.Time) {
	if l.updated.IsZero() {
		return
	}
	var kept []batch
	for _, b := range l.batches {
		if b.Ranges = ipset.Subtract(b.Ranges, ipset.Subtract(b.Ranges, now)); len(b.Ranges) > 0 {
			kept = append(kept, b)
		}
	}
	if added := ipset.Subtract(now, l.ranges); len(added) > 0 {
		kept = append(kept, batch{at, added})
	}
	if len(kept) > maxBatches {
		kept[1].Ranges = ipset.Merge(append(kept[0].Ranges, kept[1].Ranges...))
		kept = kept[1:]
	}
	l.batches = kept
}

// Feed is what is known about the downloads of an object.
type Feed struct {
	Next    time.Time // zero if it is not downloaded
	Changed time.Time // when it last gained something
	Added   int       // how many entries that were
	Updated time.Time // the last download that worked
	Error   string
}

// Feed tells about the downloads of an object.
func (m *Manager) Feed(name string) Feed {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.objects[name]
	if l == nil {
		return Feed{}
	}
	f := Feed{Next: l.next, Updated: l.updated, Error: l.err}
	if n := len(l.batches); n > 0 {
		f.Changed, f.Added = l.batches[n-1].At, len(l.batches[n-1].Ranges)
	}
	return f
}

// Since tells when a feed got the entry with a range. It is zero if the feed had
// it from the first download, or does not have it.
func (m *Manager) Since(name string, r ipset.Range) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.objects[name]; l != nil {
		for _, b := range l.batches {
			if len(ipset.Overlapping(b.Ranges, r)) > 0 {
				return b.At
			}
		}
	}
	return time.Time{}
}

// Refresh downloads a feed again now.
func (m *Manager) Refresh(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.c.Addresses {
		l := m.objects[name]
		if a.Name != name || l == nil || a.Type != api.AddressTypeFeed {
			continue
		}
		if f, ok := ready(a); ok && l.err == "" && time.Since(l.updated) < f.Every() {
			return ErrTooSoon
		}
		l.next = time.Time{}
		m.poke()
		return nil
	}
	return ErrNotFound
}
