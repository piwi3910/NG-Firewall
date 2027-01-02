package sdwan

import (
	"math"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	window   = 60 // measurements that count for loss
	recent   = 10 // measurements that count for latency and jitter
	enough   = 5  // measurements before a quality is judged
	recovery = 10 * time.Second
)

// probe is what we know about one address, reached over one line or tunnel.
type probe struct {
	state  api.SdwanMeasureState
	since  time.Time
	streak int // results in a row that disagree with state
	// The latest results, oldest first. A lost packet is negative.
	results []time.Duration
	sent    map[uint32]time.Time // no answer yet
	next    uint32
}

func newProbe() *probe {
	return &probe{state: api.SdwanMeasureStateWaiting, sent: map[uint32]time.Time{}}
}

// result adds a measurement. It reports whether the state changed.
func (p *probe) result(d time.Duration, now time.Time, failures int) bool {
	if p.results = append(p.results, d); len(p.results) > window {
		p.results = slices.Delete(p.results, 0, len(p.results)-window)
	}
	ok := d >= 0
	set := func(s api.SdwanMeasureState) bool {
		p.state, p.since, p.streak = s, now, 0
		return true
	}
	switch {
	case p.state == api.SdwanMeasureStateWaiting && ok:
		return set(api.SdwanMeasureStateUp)
	case p.state != api.SdwanMeasureStateWaiting && ok == (p.state == api.SdwanMeasureStateUp):
		p.streak = 0
		return false
	}
	if p.streak++; p.streak < failures {
		return false
	}
	if ok {
		return set(api.SdwanMeasureStateUp)
	}
	return set(api.SdwanMeasureStateDown)
}

// expire counts packets as lost that had no answer for too long.
func (p *probe) expire(now time.Time, timeout time.Duration, failures int) bool {
	var late []uint32
	for n, t := range p.sent {
		if now.Sub(t) >= timeout {
			late = append(late, n)
		}
	}
	changed := false
	for _, n := range late {
		delete(p.sent, n)
		changed = p.result(-1, now, failures) || changed
	}
	return changed
}

// Measure is the quality of a line or tunnel.
type Measure struct {
	State   api.SdwanMeasureState
	Since   time.Time
	Results int
	Latency float64 // milliseconds
	Jitter  float64 // milliseconds
	Loss    float64 // percent
}

func (m Measure) usable() bool { return m.State != api.SdwanMeasureStateDown }

func (p *probe) measure() Measure {
	m := Measure{State: p.state, Since: p.since, Results: len(p.results)}
	lost, count, steps, last := 0, 0, 0, time.Duration(-1)
	var sum, jitter time.Duration
	for i, d := range p.results {
		if d < 0 {
			lost++
			continue
		}
		if i < len(p.results)-recent {
			continue
		}
		sum += d
		count++
		if last >= 0 {
			jitter += (d - last).Abs()
			steps++
		}
		last = d
	}
	ms := func(d time.Duration, n int) float64 {
		if n == 0 {
			return 0
		}
		return math.Round(float64(d.Microseconds())/float64(n)/10) / 100
	}
	m.Latency, m.Jitter = ms(sum, count), ms(jitter, steps)
	if len(p.results) > 0 {
		m.Loss = math.Round(1000*float64(lost)/float64(len(p.results))) / 10
	}
	return m
}

// best combines the addresses that measure one line. One that works is
// enough, because the others may have troubles of their own.
func best(ms []Measure) Measure {
	if len(ms) == 0 {
		return Measure{State: api.SdwanMeasureStateUnmeasured}
	}
	rank := func(m Measure) int {
		return map[api.SdwanMeasureState]int{api.SdwanMeasureStateUp: 0, api.SdwanMeasureStateWaiting: 1}[m.State] + map[bool]int{false: 2}[m.usable()]
	}
	return slices.MinFunc(ms, func(a, b Measure) int {
		for _, d := range []float64{float64(rank(a) - rank(b)), a.Loss - b.Loss, a.Latency - b.Latency} {
			if d != 0 {
				return int(math.Copysign(1, d))
			}
		}
		return 0
	})
}

// meets tells whether m is good enough for q. What was not measured is.
func (m Measure) meets(q api.SdwanQuality) bool {
	if m.State != api.SdwanMeasureStateUp || m.Results < enough {
		return m.usable()
	}
	over := func(v float64, limit *int) bool { return limit != nil && v > float64(model.Int(limit)) }
	return !over(m.Latency, q.LatencyMs) && !over(m.Jitter, q.JitterMs) && !over(m.Loss, q.LossPercent)
}
