// Package linetest measures internet connections: their speed now and then, and
// their delay and outages all the time.
package linetest

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net/http"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	every = 10 * time.Second
	// After a miss we ask more often, to know soon whether it is an outage.
	hurry  = 2 * time.Second
	misses = 5 // in a row that make an outage

	hour        = 360 // answers of an hour
	remembered  = 30 * 24 * time.Hour
	mostTests   = 500 // per interface
	mostOutages = 200
	saveEvery   = 10 * time.Minute
	// So much of the line in use by others makes a result worthless for alerts.
	busyPart = 0.1
	dayName  = "2006-01-02"
)

// day counts seconds.
type day struct {
	Up   float64 `json:"up"`
	Down float64 `json:"down"`
}

type record struct {
	Tests   []api.SpeedTest  `json:"tests"` // oldest first, as are Outages
	Outages []api.LineOutage `json:"outages"`
	Days    map[string]*day  `json:"days"`
	Slow    int              `json:"slow"` // tests in a row
	Told    bool             `json:"told"` // that it is slow
}

type state struct {
	Seed  string             `json:"seed"` // spreads the tests of many firewalls over the night
	Saved time.Time          `json:"saved"`
	Lines map[string]*record `json:"lines"`
}

// watched is a line that is measured now.
type watched struct {
	line    api.InternetLine
	cancel  context.CancelFunc
	answers []time.Duration // of the last hour, negative for a miss
	missed  int
	first   time.Time     // of the misses
	unsure  time.Duration // since then
	down    bool
	next    time.Time // test
}

// Manager measures the lines of the running configuration.
type Manager struct {
	// Active tells whether this member of a cluster uses an interface.
	Active func(iface string) bool

	path    string
	config  func() model.Config
	publish func(kind, name, text string)
	ping    func(ctx context.Context, iface, address string) (time.Duration, error)

	mu       sync.Mutex
	ctx      context.Context
	state    state
	lines    map[string]*watched
	progress api.SpeedTestProgress
}

// New continues with what is in path. config returns the running configuration.
func New(path string, config func() model.Config) *Manager {
	m := &Manager{path: path, config: config, Active: func(string) bool { return true }, publish: events.Publish, ping: ping, lines: map[string]*watched{}}
	_ = store.ReadJSON(path, &m.state) // missing on the first start
	if m.state.Lines == nil {
		m.state.Lines = map[string]*record{}
	}
	if m.state.Seed == "" {
		m.state.Seed = rand.Text()
	}
	// Nobody knows how an outage went on while we did not run.
	for _, r := range m.state.Lines {
		if n := len(r.Outages); n > 0 && r.Outages[n-1].End == nil {
			r.Outages[n-1].End = model.Ptr(m.state.Saved)
		}
	}
	return m
}

// save is called with mu.
func (m *Manager) save() {
	m.state.Saved = time.Now()
	if err := store.WriteJSON(m.path, m.state); err != nil {
		slog.Error("remembering the measurements of the internet lines", "error", err)
	}
}

func (m *Manager) record(iface string) *record {
	r := m.state.Lines[iface]
	if r == nil {
		r = &record{}
		m.state.Lines[iface] = r
	}
	if r.Days == nil {
		r.Days = map[string]*day{}
	}
	return r
}

// Run measures until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.mu.Unlock()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	saved := time.Now()
	for {
		m.follow(ctx, m.config(), time.Now())
		m.mu.Lock()
		if len(m.lines) > 0 && time.Since(saved) > saveEvery {
			saved = time.Now()
			m.save()
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			m.mu.Lock()
			if len(m.lines) > 0 {
				m.save()
			}
			m.mu.Unlock()
			return
		case <-t.C:
		}
	}
}

// Renamed keeps the results of a line whose interface gets another name.
func (m *Manager) Renamed(entries []model.Renamed) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if model.Move(m.state.Lines, "interfaces", entries) {
		for name, r := range m.state.Lines {
			for i := range r.Tests {
				r.Tests[i].Interface = name
			}
			for i := range r.Outages {
				r.Outages[i].Interface = name
			}
		}
		m.save()
	}
}

// follow starts and stops watching as c says, and starts tests that are due.
func (m *Manager) follow(ctx context.Context, c model.Config, now time.Time) {
	m.mu.Lock()
	want := map[string]api.InternetLine{}
	for _, l := range model.List(c.InternetLines) {
		if !model.Bool(l.Disabled) && !model.InterfaceOff(c, l.Interface) {
			want[l.Interface] = l
		}
	}
	for n, w := range m.lines {
		if l, ok := want[n]; !ok || !reflect.DeepEqual(l, w.line) {
			w.cancel()
			delete(m.lines, n)
		}
	}
	for n := range m.state.Lines {
		if !slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return i.Name == n }) {
			delete(m.state.Lines, n)
		}
	}
	due := ""
	for n, l := range want {
		w := m.lines[n]
		if w == nil {
			wctx, cancel := context.WithCancel(ctx)
			w = &watched{line: l, cancel: cancel, next: next(c, l, now.In(model.Location(c)), m.state.Seed)}
			// After a change of the settings an outage goes on.
			if r := m.record(n); len(r.Outages) > 0 && r.Outages[len(r.Outages)-1].End == nil {
				w.down = true
			}
			m.lines[n] = w
			go m.watch(wctx, w)
		}
		if !w.next.IsZero() && !now.Before(w.next) && !m.progress.Running {
			w.next = next(c, l, now.In(model.Location(c)), m.state.Seed)
			if !w.down && due == "" {
				due = n
			}
		}
	}
	m.mu.Unlock()
	if due != "" && m.Active(due) {
		if err := m.start(due, true); err != nil {
			slog.Warn("speed test", "interface", due, "error", err)
		}
	}
}

// next returns when l is tested after now, in the time zone of now.
func next(c model.Config, l api.InternetLine, now time.Time, seed string) time.Time {
	hours := 24
	if l.Test != nil {
		switch *l.Test {
		case api.InternetLineTestNever:
			return time.Time{}
		case api.InternetLineTestSixHourly:
			hours = 6
		case api.InternetLineTestHourly:
			hours = 1
		}
	}
	if during := model.List(l.During); len(during) > 0 {
		w, after := model.Around(c, during, now)
		if w.Within(now) {
			for i := hours; ; i += hours {
				t := time.Date(w.From.Year(), w.From.Month(), w.From.Day(), w.From.Hour()+i, w.From.Minute(), 0, 0, w.From.Location())
				if !t.Before(w.To) {
					break
				}
				if t.After(now) {
					return t
				}
			}
		}
		return after.From
	}
	var h, minute int
	if t, err := time.Parse("15:04", model.Str(l.Time)); err == nil {
		h, minute = t.Hour(), t.Minute()
	} else {
		f := fnv.New32a()
		_, _ = f.Write([]byte(seed + l.Interface))
		n := int(f.Sum32() % (4 * 60))
		h, minute = 1+n/60, n%60
	}
	y, mo, d := now.Date()
	for i := -24; ; i += hours {
		if t := time.Date(y, mo, d, h+i, minute, 0, 0, now.Location()); t.After(now) {
			return t
		}
	}
}

func (m *Manager) watch(ctx context.Context, w *watched) {
	at := time.Now()
	for {
		wait := every
		if !m.Active(w.line.Interface) {
			at = time.Now() // the other member measures it
		} else {
			took, err := m.ask(ctx, w.line)
			if ctx.Err() != nil {
				return
			}
			now := time.Now()
			wait = m.answer(w, took, err, now, min(now.Sub(at), 2*every))
			at = now
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// ask returns the delay of l.
func (m *Manager) ask(ctx context.Context, l api.InternetLine) (time.Duration, error) {
	if a := model.Str(l.Ping); a != "" {
		return m.ping(ctx, l.Interface, a)
	}
	d, err := m.ping(ctx, l.Interface, model.LinePing)
	if err != nil { // that may be the fault of the other side
		d, err = m.ping(ctx, l.Interface, model.LinePingToo)
	}
	return d, err
}

// answer notes what one question gave after d, and returns when to ask again.
func (m *Manager) answer(w *watched, took time.Duration, err error, now time.Time, d time.Duration) time.Duration {
	n := w.line.Interface
	m.mu.Lock()
	if m.lines[n] != w {
		m.mu.Unlock()
		return every // its settings changed meanwhile
	}
	r := m.record(n)
	if err != nil {
		took = -1
	}
	if w.answers = append(w.answers, took); len(w.answers) > hour {
		w.answers = w.answers[1:]
	}
	count := func(up bool, d time.Duration) {
		k := now.UTC().Format(dayName)
		if r.Days[k] == nil {
			r.Days[k] = &day{}
			for k := range r.Days {
				if t, err := time.Parse(dayName, k); err != nil || now.Sub(t) > remembered+24*time.Hour {
					delete(r.Days, k)
				}
			}
		}
		if up {
			r.Days[k].Up += d.Seconds()
		} else {
			r.Days[k].Down += d.Seconds()
		}
	}
	kind, text, wait := "", "", every
	switch {
	case err == nil && w.down:
		o := &r.Outages[len(r.Outages)-1]
		o.End = &now
		count(false, d)
		w.down, w.missed, w.unsure = false, 0, 0
		m.save()
		kind, text = "line-up", fmt.Sprintf("The internet line %s works again, after %s", n, span(now.Sub(o.Start)))
	case err == nil:
		count(true, w.unsure+d)
		w.missed, w.unsure = 0, 0
	case w.down:
		count(false, d)
	default:
		if w.missed++; w.missed == 1 {
			w.first = now
		}
		w.unsure += d
		if wait = hurry; w.missed >= misses {
			w.down, wait = true, every
			count(false, w.unsure)
			w.unsure = 0
			r.Outages = append(r.Outages, api.LineOutage{Interface: n, Start: w.first})
			if len(r.Outages) > mostOutages {
				r.Outages = r.Outages[1:]
			}
			m.save()
			kind, text = "line-down", fmt.Sprintf("The internet line %s does not work", n)
		}
	}
	m.mu.Unlock()
	if kind != "" {
		m.publish(kind, n, text)
	}
	return wait
}

func span(d time.Duration) string {
	one := func(n int, what string) string {
		if n == 1 {
			return "1 " + what
		}
		return strconv.Itoa(n) + " " + what + "s"
	}
	switch {
	case d < time.Minute:
		return one(int(d.Seconds()), "second")
	case d < 2*time.Hour:
		return one(int(d.Minutes()), "minute")
	}
	return one(int(d.Hours()), "hour")
}

var took = regexp.MustCompile(`time[=<]([0-9.]+) ms`)

func ping(ctx context.Context, iface, address string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ping", "-n", "-c", "1", "-W", "2", "-I", iface, "--", address).Output()
	if err != nil {
		return 0, errors.New("no answer")
	}
	f := took.FindSubmatch(out)
	if f == nil {
		return 0, errors.New("no time in the answer of ping")
	}
	ms, err := strconv.ParseFloat(string(f[1]), 64)
	return time.Duration(ms * float64(time.Millisecond)), err
}

// ErrRunning says that only one test runs at a time.
var ErrRunning = errors.New("a speed test runs already")

// Start tests a line now.
func (m *Manager) Start(iface string) error { return m.start(iface, false) }

func (m *Manager) start(iface string, scheduled bool) error {
	c := m.config()
	l := api.InternetLine{Interface: iface}
	if i := slices.IndexFunc(model.List(c.InternetLines), func(l api.InternetLine) bool { return l.Interface == iface }); i >= 0 {
		l = model.List(c.InternetLines)[i]
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.ctx == nil:
		return errors.New("the firewall is still starting")
	case m.progress.Running:
		return ErrRunning
	}
	m.progress = api.SpeedTestProgress{Running: true, Interface: &iface}
	go func() {
		t := m.test(m.ctx, l, targetOf(model.Str(l.Server)))
		t.Scheduled = scheduled
		if m.ctx.Err() == nil {
			m.finish(l, t, limits(c, iface))
		}
	}()
	return nil
}

// limits returns the shaping of an interface, or nil.
func limits(c model.Config, iface string) *api.Shaping {
	for _, s := range model.List(c.Shaping) {
		if s.Interface == iface && !model.Bool(s.Disabled) {
			return &s
		}
	}
	return nil
}

func ms(d time.Duration) float64 { return float64(d.Round(100*time.Microsecond).Microseconds()) / 1000 }

func round(v float64) float64 { return float64(int(v*10+0.5)) / 10 }

// test measures everything about l.
func (m *Manager) test(ctx context.Context, l api.InternetLine, to target) api.SpeedTest {
	step := func(s api.SpeedTestProgressStep) func(float64) {
		set := func(mbit float64) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.progress.Step, m.progress.Mbit = &s, nil
			if mbit > 0 {
				m.progress.Mbit = model.Ptr(round(mbit))
			}
		}
		set(0)
		return set
	}
	t := api.SpeedTest{Interface: l.Interface, Time: time.Now(), Server: to.name}
	fail := func(err error) api.SpeedTest {
		t.Error = model.Ptr(err.Error())
		return t
	}

	step(api.SpeedTestProgressStepDelay)
	c := (&meter{conns: map[*counted]bool{}}).client(l.Interface)
	defer c.CloseIdleConnections()
	began := time.Now()
	in, out := carried(l.Interface)
	middle, change, err := to.idle(ctx, c)
	if err != nil {
		return fail(err)
	}
	t.Milliseconds, t.Jitter = ms(middle), model.Ptr(ms(change))
	select { // what others use needs a moment to show
	case <-ctx.Done():
	case <-time.After(time.Second - time.Since(began)):
	}
	in2, out2 := carried(l.Interface)
	othersIn, othersOut := mbit(in2-in, time.Since(began)), mbit(out2-out, time.Since(began))

	var moved uint64
	for _, d := range []struct {
		step   api.SpeedTestProgressStep
		one    func(context.Context, *http.Client) error
		speed  *float64
		delay  **float64
		others float64
	}{
		{api.SpeedTestProgressStepDownload, to.fetch, &t.DownloadMbit, &t.DownloadMilliseconds, othersIn},
		{api.SpeedTestProgressStepUpload, to.push, &t.UploadMbit, &t.UploadMilliseconds, othersOut},
	} {
		r, err := to.fill(ctx, l.Interface, d.one, step(d.step))
		moved += r.bytes
		t.Megabytes = model.Ptr(int(moved / 1e6))
		if err != nil {
			return fail(fmt.Errorf("%s: %w", d.step, err))
		}
		*d.speed = round(r.mbit)
		if r.delay > 0 {
			*d.delay = model.Ptr(ms(r.delay))
		}
		t.Busy = t.Busy || d.others > busyPart*r.mbit
	}
	return t
}

// finish remembers t, and tells when the line is slower than promised.
func (m *Manager) finish(l api.InternetLine, t api.SpeedTest, s *api.Shaping) {
	t.Shaped = s != nil
	m.mu.Lock()
	m.progress = api.SpeedTestProgress{}
	r := m.record(l.Interface)
	r.Tests = append(r.Tests, t)
	if len(r.Tests) > mostTests {
		r.Tests = r.Tests[1:]
	}
	kind, text := "", ""
	part := float64(cmp.Or(model.Int(l.AlertBelowPercent), model.LinePercent)) / 100
	slow := ""
	for _, d := range []struct {
		name     string
		promised *int
		limit    func() int
		got      float64
	}{
		{"receives", l.DownloadMbit, func() int { return s.DownloadMbit }, t.DownloadMbit},
		{"sends", l.UploadMbit, func() int { return s.UploadMbit }, t.UploadMbit},
	} {
		want := model.Int(d.promised)
		if s != nil && want > 0 {
			want = min(want, d.limit()) // no fault of the provider
		}
		if slow == "" && want > 0 && d.got < part*float64(want) {
			slow = fmt.Sprintf("The internet line %s is slow: it %s with %.0f instead of %d Mbit/s", l.Interface, d.name, d.got, want)
		}
	}
	if t.Error == nil && (!t.Busy || slow == "") {
		switch {
		case slow != "":
			if r.Slow++; r.Slow >= 2 && !r.Told {
				r.Told = true
				kind, text = "line-slow", slow
			}
		default:
			if r.Slow = 0; r.Told {
				r.Told = false
				kind, text = "line-fast", fmt.Sprintf("The internet line %s is as fast as it should be again", l.Interface)
			}
		}
	}
	m.save()
	m.mu.Unlock()
	if kind != "" {
		m.publish(kind, l.Interface, text)
	}
}

// Progress tells about the test that runs now.
func (m *Manager) Progress() api.SpeedTestProgress {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.progress
}

// Last returns the newest complete test of a line that others did not disturb.
func (m *Manager) Last(iface string) (api.SpeedTest, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.state.Lines[iface]; r != nil {
		for _, t := range slices.Backward(r.Tests) {
			if t.Error == nil && !t.Busy {
				return t, true
			}
		}
	}
	return api.SpeedTest{}, false
}

// Recent is how a line was in the last minutes.
type Recent struct {
	Milliseconds *float64 // nil without any answer
	LossPercent  float64
}

// lately is how many of the newest answers Lately looks at, which is three minutes.
const lately = 18

// Lately tells how each measured line was in the last minutes.
func (m *Manager) Lately() map[string]Recent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Recent{}
	for name, w := range m.lines {
		answers := w.answers[max(0, len(w.answers)-lately):]
		var good []time.Duration
		for _, a := range answers {
			if a >= 0 {
				good = append(good, a)
			}
		}
		if len(answers) == 0 {
			continue
		}
		r := Recent{LossPercent: round(100 * float64(len(answers)-len(good)) / float64(len(answers)))}
		if slices.Sort(good); len(good) > 0 {
			r.Milliseconds = model.Ptr(ms(good[len(good)/2]))
		}
		out[name] = r
	}
	return out
}

// Status tells everything about the lines.
func (m *Manager) Status() api.LinesStatus {
	c := m.config()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := api.LinesStatus{Lines: []api.LineStatus{}, Outages: []api.LineOutage{}, Tests: []api.SpeedTest{}}
	since := time.Now().Add(-remembered)
	for _, l := range model.List(c.InternetLines) {
		w := m.lines[l.Interface]
		if w == nil {
			continue
		}
		s := api.LineStatus{Interface: l.Interface, Up: !w.down}
		var good, lost int
		var sum time.Duration
		for _, a := range w.answers {
			if a < 0 {
				lost++
			} else {
				good++
				sum += a
			}
		}
		if s.Measured = good > 0 || w.down; good > 0 {
			s.Milliseconds = model.Ptr(ms(sum / time.Duration(good)))
		}
		if good+lost > 0 {
			s.LossPercent = model.Ptr(round(100 * float64(lost) / float64(good+lost)))
		}
		if !w.next.IsZero() {
			s.NextTest = model.Ptr(w.next)
		}
		if r := m.state.Lines[l.Interface]; r != nil {
			var up, down float64
			for _, d := range r.Days {
				up, down = up+d.Up, down+d.Down
			}
			if up+down > 0 {
				// Rounded down, so that 100 means no outage.
				s.AvailablePercent = model.Ptr(float64(int(up/(up+down)*10000)) / 100)
			}
			for _, o := range r.Outages {
				if o.End == nil || o.End.After(since) {
					s.Outages++
				}
			}
		}
		out.Lines = append(out.Lines, s)
	}
	for _, r := range m.state.Lines {
		out.Tests = append(out.Tests, r.Tests...)
		out.Outages = append(out.Outages, r.Outages...)
	}
	slices.SortStableFunc(out.Tests, func(a, b api.SpeedTest) int { return b.Time.Compare(a.Time) })
	slices.SortStableFunc(out.Outages, func(a, b api.LineOutage) int { return b.Start.Compare(a.Start) })
	return out
}
