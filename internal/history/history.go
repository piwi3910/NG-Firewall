// Package history remembers what the firewall measured, for graphs. Its size
// never grows: the longer ago, the coarser it gets.
package history

import (
	"encoding/gob"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// maxSeries limits the memory, which is about 10 kB for each.
const maxSeries = 500

// format changes when a file of an earlier version cannot be read.
const format = 1

// The names of measurements. Those that end with a space have a name after
// them: of an interface, or for delay and loss what was measured, as kind:name.
const (
	Receive     = "receive "
	Send        = "send "
	Delay       = "delay "
	Loss        = "loss "
	Processor   = "processor"
	Memory      = "memory"
	Connections = "connections"
	Temperature = "temperature"
	Allowed     = "allowed"
	Blocked     = "blocked"
	Alerts      = "alerts"
)

type span struct {
	step  int64 // seconds between two points
	slots int64
}

// Range is how far back a graph goes.
type Range int

// The ranges there are.
const (
	Hour Range = iota
	Day
	Week
	Month
	ranges
)

var spans = [ranges]span{{10, 360}, {120, 720}, {900, 672}, {3600, 744}}

// line is what was measured of one thing. A point is the average of its step.
type line struct {
	Values [ranges][]float32
	Counts [ranges]float32 // measurements in the newest point
	Last   int64
}

// contents are what is written to disk.
type contents struct {
	Format int
	Slots  [ranges][]int64 // which step a point is about
	Lines  map[string]*line
	Usage  [ranges][]bucket
}

// History keeps measurements in memory, and on disk while the firewall is off.
type History struct {
	path string
	mu   sync.Mutex
	c    contents
}

func empty() contents {
	c := contents{Format: format, Lines: map[string]*line{}}
	for i, s := range spans {
		c.Slots[i] = make([]int64, s.slots)
		c.Usage[i] = make([]bucket, usageSpans[i].slots)
	}
	return c
}

func (c *contents) complete() bool {
	for i, s := range spans {
		if len(c.Slots[i]) != int(s.slots) || len(c.Usage[i]) != int(usageSpans[i].slots) {
			return false
		}
		for _, l := range c.Lines {
			if l == nil || len(l.Values[i]) != int(s.slots) {
				return false
			}
		}
	}
	return c.Format == format && c.Lines != nil
}

// Open continues with what is in dir. A file that cannot be read is replaced.
func Open(dir string) *History {
	h := &History{path: filepath.Join(dir, "history"), c: empty()}
	f, err := os.Open(h.path)
	if err != nil {
		return h
	}
	defer f.Close()
	var c contents
	if gob.NewDecoder(f).Decode(&c) == nil && c.complete() {
		h.c = c
	}
	return h
}

// Save writes everything to disk.
func (h *History) Save() error {
	f, err := os.CreateTemp(filepath.Dir(h.path), ".history")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	h.mu.Lock()
	err = gob.NewEncoder(f).Encode(h.c)
	h.mu.Unlock()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), h.path)
}

var missing = float32(math.NaN())

// Add remembers measurements by their name.
func (h *History) Add(now time.Time, values map[string]float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t := now.Unix()
	for i, s := range spans {
		slot := t / s.step
		if at := slot % s.slots; h.c.Slots[i][at] != slot {
			h.c.Slots[i][at] = slot
			for _, l := range h.c.Lines {
				l.Values[i][at], l.Counts[i] = missing, 0
			}
		}
	}
	for name, v := range values {
		l := h.c.Lines[name]
		if l == nil {
			if len(h.c.Lines) >= maxSeries {
				continue
			}
			l = &line{}
			for i, s := range spans {
				l.Values[i] = make([]float32, s.slots)
				for j := range l.Values[i] {
					l.Values[i][j] = missing
				}
			}
			h.c.Lines[name] = l
		}
		l.Last = t
		for i, s := range spans {
			p := &l.Values[i][t/s.step%s.slots]
			if l.Counts[i]++; l.Counts[i] == 1 {
				*p = float32(v)
			} else {
				*p += (float32(v) - *p) / l.Counts[i]
			}
		}
	}
	for name, l := range h.c.Lines {
		if t-l.Last > spans[Month].step*spans[Month].slots {
			delete(h.c.Lines, name)
		}
	}
}

// Graph is a part of the history. In a point where nothing was measured, a
// value is -1.
type Graph struct {
	From   time.Time
	Step   time.Duration
	Points int
	Values map[string][]float64
}

// Read returns the points of a range until now, the oldest first.
func (h *History) Read(r Range, now time.Time) Graph {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := spans[r]
	first := now.Unix()/s.step - s.slots + 1
	g := Graph{From: time.Unix(first*s.step, 0).UTC(), Step: time.Duration(s.step) * time.Second, Points: int(s.slots), Values: map[string][]float64{}}
	for name, l := range h.c.Lines {
		out, any := make([]float64, s.slots), false
		for i := range out {
			slot := first + int64(i)
			v := l.Values[r][slot%s.slots]
			if h.c.Slots[r][slot%s.slots] != slot || v != v {
				out[i] = -1
				continue
			}
			// Three digits are plenty for a graph, and a third of the size.
			out[i], any = rounded(float64(v)), true
		}
		if any {
			g.Values[name] = out
		}
	}
	return g
}

func rounded(v float64) float64 {
	if v == 0 {
		return 0
	}
	p := math.Pow(10, math.Floor(math.Log10(math.Abs(v)))-3)
	if p >= 1 {
		return math.Round(v/p) * p
	}
	return math.Round(v/p) / math.Round(1/p)
}
