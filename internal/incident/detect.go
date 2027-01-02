package incident

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/hardware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/history"
)

const (
	samples = 12 // measurements that one look takes the middle of, two minutes
	steady  = 18 // looks in a row that must agree, three minutes

	// enough is how many points of two minutes are needed to know what is usual,
	// which is six hours.
	enough = 180
	// A time of the day is known after this many earlier days.
	enoughDays = 3

	fillsWithin = 7 * 24 * time.Hour
	full        = 95
)

// metric says how to judge a measurement.
type metric struct {
	kind     string
	on       string
	label    string
	unit     string
	category api.IncidentCategory
	severity int
	// Differences below the larger of these two never count: a part of what is
	// usual, and an amount.
	part, amount float64
	least        float64 // a value below this is no trouble, whatever is usual
	stops        bool    // trouble is when it falls to nothing, not when it grows
	// Looks in a row that must agree, and a part of the spreads that are too far.
	// Zero is steady, and all of them.
	steady int
	near   float64
}

// metricOf tells how to judge the measurement with a name in the history. Most
// of what the hardware says is judged by internal/hardware, which knows its limits.
func metricOf(name string) (metric, bool) {
	what, of, named := strings.Cut(name, " ")
	switch name {
	case history.Processor:
		return metric{kind: "processor", on: Machine, label: "Processor load", unit: "%", category: api.IncidentCategoryLoad, severity: weak, amount: 10, least: 60}, true
	case history.Memory:
		return metric{kind: "memory", on: Machine, label: "Memory use", unit: "%", category: api.IncidentCategoryLoad, severity: weak, amount: 4, least: 70}, true
	case history.Temperature:
		return metric{kind: "temperature", on: Machine, label: "Processor temperature", unit: " °C", category: api.IncidentCategoryHardware, severity: weak, amount: 4, least: 65}, true
	case history.Connections:
		return metric{kind: "connections", on: Machine, label: "Connections", category: api.IncidentCategoryLoad, severity: weak, part: .2, amount: 200, least: 2000}, true
	case history.Blocked:
		return metric{kind: "blocked", on: Machine, label: "Blocked connections per minute", category: api.IncidentCategorySecurity, severity: weak, part: .3, amount: 20, least: 200}, true
	}
	if kind, lost, ok := hardware.Parse(name); ok {
		if kind != api.HardwareSeriesKindLost {
			return metric{}, false
		}
		return metric{kind: "packet-errors", on: On(onInterface, lost), label: "Lost or damaged packets per second", category: api.IncidentCategoryNetwork, severity: strong, amount: 1, least: 5}, true
	}
	if !named || of == "" {
		return metric{}, false
	}
	switch what + " " {
	case history.Delay:
		// Latency of real lines goes up for some minutes all the time. Small deviations that
		// last are trouble more often than large ones that do not (docs/incidents.md, Why statistics).
		return metric{kind: "latency", on: of, label: "Latency", unit: " ms", category: api.IncidentCategoryInternet, severity: strong, part: .15, amount: 3, least: 5, steady: 60, near: .5}, true
	case history.Loss:
		return metric{kind: "packet-loss", on: of, label: "Packet loss", unit: "%", category: api.IncidentCategoryInternet, severity: strong, amount: 1, least: 5}, true
	case history.Receive:
		return metric{kind: "no-traffic", on: On(onInterface, of), label: "Received traffic", unit: " bit/s", category: api.IncidentCategoryNetwork, severity: weak, stops: true}, true
	}
	return metric{}, false
}

// usual is what a measurement normally is: the middle, and how far most are from it.
type usual struct {
	middle, spread float64
	low            float64 // below this it almost never is
	known          bool
}

func middle(v []float64) float64 {
	s := slices.Sorted(slices.Values(v))
	n := len(s)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

func usualOf(v []float64) usual {
	m := middle(v)
	off := make([]float64, len(v))
	for i, x := range v {
		off[i] = math.Abs(x - m)
	}
	s := slices.Sorted(slices.Values(v))
	// The factor makes it the same as a standard deviation for normal noise, but
	// outliers do not count.
	return usual{middle: m, spread: 1.4826 * middle(off), low: s[len(s)/20], known: true}
}

// line follows one measurement.
type line struct {
	metric
	recent []float64
	day    usual // of the last 24 hours
	hour   usual // of this time of the day, on earlier days
	odd    int   // looks in a row that disagree with the state
	bad    bool  // it is not as usual now
	seen   time.Time
}

// width is how far from usual is too far, in spreads.
var width = map[api.IncidentsSensitivity]float64{api.IncidentsSensitivityLow: 9, api.IncidentsSensitivityNormal: 6, api.IncidentsSensitivityHigh: 4}

// far returns whether v is too far from what is usual, with how many spreads
// count. A time of the day with other habits, such as a backup each night, is usual.
func (l *line) far(v, spreads float64) bool {
	if !l.day.known {
		return false
	}
	if l.stops {
		// Only for what never stops by itself: traffic that is always there.
		low := l.day.low
		if l.hour.known {
			low = min(low, l.hour.low)
		}
		return low >= 50_000 && v < low/50
	}
	if v < l.least {
		return false
	}
	above := func(u usual) bool {
		return v > u.middle+spreads*max(u.spread, l.part*u.middle/3, l.amount/3)
	}
	return above(l.day) && (!l.hour.known || above(l.hour))
}

// detector finds measurements that are not as usual.
type detector struct {
	lines map[string]*line
}

// learn takes what is usual from the history.
func (d *detector) learn(h *history.History, now time.Time) {
	day, week := h.Read(history.Day, now), h.Read(history.Week, now)
	hours := now.Hour()
	for name, l := range d.lines {
		// The newest points can be of trouble that goes on.
		v := valid(day.Values[name], 15)
		if l.day = (usual{}); len(v) >= enough {
			l.day = usualOf(v)
		}
		l.hour = usual{}
		var same []float64
		days := map[int]bool{}
		for i, x := range week.Values[name] {
			at := week.From.Add(time.Duration(i) * week.Step).In(now.Location())
			if x < 0 || now.Sub(at) < 20*time.Hour {
				continue
			}
			if off := (at.Hour() - hours + 36) % 24; off >= 11 && off <= 13 {
				same = append(same, x)
				days[at.YearDay()] = true
			}
		}
		if len(days) >= enoughDays {
			l.hour = usualOf(same)
		}
	}
}

func valid(v []float64, without int) []float64 {
	var out []float64
	for _, x := range v[:max(0, len(v)-without)] {
		if x >= 0 {
			out = append(out, x)
		}
	}
	return out
}

// look takes new measurements. It returns signals for those that are not as usual
// any more, and what is over.
func (d *detector) look(now time.Time, values map[string]float64, spreads float64) (found []Signal, over []Signal) {
	for name, v := range values {
		l := d.lines[name]
		if l == nil {
			m, ok := metricOf(name)
			if !ok {
				continue
			}
			l = &line{metric: m}
			d.lines[name] = l
		}
		l.seen = now
		if l.recent = append(l.recent, v); len(l.recent) > samples {
			l.recent = l.recent[1:]
		}
		if len(l.recent) < samples {
			continue
		}
		v := middle(l.recent)
		bound := spreads * cmp.Or(l.near, 1)
		if l.bad {
			bound /= 2 // so that it does not go back and forth
		}
		if l.far(v, bound) == l.bad {
			l.odd = 0
			continue
		}
		if l.odd++; l.odd < cmp.Or(l.steady, steady) {
			continue
		}
		l.bad, l.odd = !l.bad, 0
		s := Signal{Time: now, Last: now, Source: fromMetric, Kind: l.kind, On: l.on, Severity: l.severity, category: l.category, lasts: true, Count: 1}
		if !l.bad {
			over = append(over, s)
			continue
		}
		s.Time = now.Add(-time.Duration(cmp.Or(l.steady, steady)+samples/2) * 10 * time.Second) // when it began
		s.Value, s.Usual = v, l.day.middle
		s.Text = fmt.Sprintf("%s is %s. Usual is %s", l.label, amount(v, l.unit), amount(l.day.middle, l.unit))
		found = append(found, s)
	}
	for name, l := range d.lines {
		// An interface or monitor that is gone.
		if now.Sub(l.seen) > 10*time.Minute {
			if l.bad {
				over = append(over, Signal{Time: now, Last: now, Source: fromMetric, Kind: l.kind, On: l.on})
			}
			delete(d.lines, name)
		}
	}
	return found, over
}

// amount writes a value as people read it.
func amount(v float64, unit string) string {
	if unit == " bit/s" {
		for _, u := range []struct {
			n float64
			s string
		}{{1e9, " Gbit/s"}, {1e6, " Mbit/s"}, {1e3, " kbit/s"}} {
			if v >= u.n {
				return fmt.Sprintf("%.1f%s", v/u.n, u.s)
			}
		}
	}
	if v >= 100 || v == math.Trunc(v) {
		return fmt.Sprintf("%.0f%s", v, unit)
	}
	return fmt.Sprintf("%.1f%s", v, unit)
}

// forecast looks at where slow changes lead to. It returns all that hold now, so
// what is missing is over.
func forecast(h *history.History, now time.Time) []Signal {
	var out []Signal
	week, day := h.Read(history.Week, now), h.Read(history.Day, now)
	for name, v := range week.Values {
		if kind, path, ok := hardware.Parse(name); ok && kind == api.HardwareSeriesKindFileSystem {
			if left, used, ok := fills(v, week.Step); ok {
				out = append(out, Signal{Time: now, Last: now, Source: fromForecast, Kind: "disk-fills", On: Machine, Sub: path, Severity: strong, category: api.IncidentCategoryHardware, lasts: true, Count: 1, Value: used,
					Text: fmt.Sprintf("The file system %s is %.0f%% full and is full in about %s if it goes on like this", path, used, days(left))})
			}
			continue
		}
		on, ok := strings.CutPrefix(name, history.Delay)
		if !ok {
			continue
		}
		// The last day against what came more than two days ago.
		then, lately := valid(v, int(48*time.Hour/week.Step)), valid(day.Values[name], 0)
		if len(then) < int(48*time.Hour/week.Step) || len(lately) < 2*enough {
			continue
		}
		if a, b := middle(then), middle(lately); b > 1.5*a && b > a+8 {
			out = append(out, Signal{Time: now, Last: now, Source: fromForecast, Kind: "latency-trend", On: on, Severity: strong, category: api.IncidentCategoryInternet, lasts: true, Count: 1, Value: b, Usual: a,
				Text: fmt.Sprintf("Latency was %s in the last 24 hours and %s earlier this week", amount(b, " ms"), amount(a, " ms"))})
		}
	}
	return out
}

// fills tells how long it takes until a file system is full. It takes the middle
// of the slopes between all pairs of points, which files that come and go do not change.
func fills(v []float64, step time.Duration) (left time.Duration, used float64, ok bool) {
	type point struct{ x, y float64 }
	var all []point
	for i, y := range v {
		if y >= 0 {
			all = append(all, point{float64(i), y})
		}
	}
	if len(all) < int(24*time.Hour/step) {
		return 0, 0, false
	}
	slope := func(l []point) float64 {
		var few []point
		for i := 0; i < len(l); i += 1 + len(l)/96 {
			few = append(few, l[i])
		}
		var s []float64
		for i, a := range few {
			for _, b := range few[i+1:] {
				s = append(s, (b.y-a.y)/(b.x-a.x))
			}
		}
		return middle(s)
	}
	used = all[len(all)-1].y
	// The last day must agree, or it was something that is over.
	n := min(slope(all), slope(all[len(all)-int(24*time.Hour/step):]))
	if used < 50 || n <= 0 {
		return 0, 0, false
	}
	steps := max(0, full-used) / n
	if steps > float64(fillsWithin/step) {
		return 0, 0, false
	}
	return time.Duration(steps * float64(step)), used, true
}

func days(d time.Duration) string {
	if d < 48*time.Hour {
		return fmt.Sprintf("%d hours", max(1, int(d.Hours())))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}
