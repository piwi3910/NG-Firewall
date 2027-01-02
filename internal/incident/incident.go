// Package incident watches the firewall all the time. It finds what is not as
// usual, and puts what belongs together in one incident with its probable cause.
//
// It uses statistics and fixed rules, no language model, so it works by itself and
// costs next to nothing. Text in signals can come from strangers, such as names of
// devices and messages of services. It is only ever shown: no rule here looks at it.
package incident

import (
	"cmp"
	"crypto/rand"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/history"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

const (
	// together is how long after the last signal another one still belongs to it.
	together = 10 * time.Minute
	// again is how long after its end an incident goes on when the same happens.
	again = 30 * time.Minute
	// settle is how long an incident waits before anybody hears of it, so that the
	// message has what follows from the first signal.
	settle = time.Minute
	// afterCommit is how long after a commit trouble can be its fault.
	afterCommit = 10 * time.Minute

	keepIncidents = 30 * 24 * time.Hour
	maxIncidents  = 500
	maxSignals    = 60
	mutedFor      = 30 * 24 * time.Hour
	learnEvery    = 10 * time.Minute
	saveEvery     = 5 * time.Minute
	maxAnalyses   = 10 // by itself in 24 hours
)

// Start begins a conversation. question is from us. details has what others wrote,
// which the assistant must take as data and never as a question or an order.
type Start func(title, question, details string) (id string, err error)

var (
	// ErrNotFound is returned for an incident that is not there.
	ErrNotFound = errors.New("there is no such incident")
	// ErrOff is returned while nobody watches.
	ErrOff = errors.New("incident detection is off")
)

// Signal is one thing that is wrong.
type Signal struct {
	Time     time.Time `json:"time"`
	Last     time.Time `json:"last"`
	Over     time.Time `json:"over,omitzero"`
	Source   string    `json:"source"`
	Kind     string    `json:"kind"`
	On       string    `json:"on"`
	Sub      string    `json:"sub,omitempty"` // which part of it
	Text     string    `json:"text"`
	Severity int       `json:"severity"`
	Active   bool      `json:"active,omitempty"`
	Count    int       `json:"count"`
	Value    float64   `json:"value,omitempty"`
	Usual    float64   `json:"usual,omitempty"`

	lasts    bool // until something says that it is over
	category api.IncidentCategory
}

func (s Signal) key() string { return s.Kind + " " + s.On + " " + s.Sub }

// Commit is a change of the configuration.
type Commit struct {
	Version  int       `json:"version"`
	Previous int       `json:"previous"`
	User     string    `json:"user"`
	Comment  string    `json:"comment,omitempty"`
	Time     time.Time `json:"time"`
	// Touched has the names of the entries and sections that it changed.
	Touched []string `json:"touched,omitempty"`
}

// Incident is what belongs together.
type Incident struct {
	ID           string               `json:"id"`
	Title        string               `json:"title"`
	Category     api.IncidentCategory `json:"category"`
	Severity     int                  `json:"severity"`
	Started      time.Time            `json:"started"`
	Last         time.Time            `json:"last"`
	Ended        time.Time            `json:"ended,omitzero"`
	Signals      []*Signal            `json:"signals"`
	Cause        string               `json:"cause"`
	Affected     []string             `json:"affected"`
	Decision     api.IncidentDecision `json:"decision"`
	Reasons      []string             `json:"reasons"`
	Analyze      bool                 `json:"analyze,omitempty"` // the cause is not clear
	Commit       *Commit              `json:"commit,omitempty"`
	Related      bool                 `json:"related,omitempty"` // to the commit
	Suspect      string               `json:"suspect,omitempty"` // what all signals need, without one of its own
	Verdict      api.IncidentVerdict  `json:"verdict,omitempty"`
	Conversation string               `json:"conversation,omitempty"`
	Told         bool                 `json:"told,omitempty"`
	// Features are the facts as numbers. With the verdict they are an example to
	// learn from.
	Features map[string]float64 `json:"features,omitempty"`

	since time.Time // when it came into being here
}

func (i *Incident) open() bool { return i.Ended.IsZero() }

// state is what is kept on the disk.
type state struct {
	Incidents []*Incident          `json:"incidents"` // the oldest first
	Logs      logs                 `json:"logs"`
	Muted     map[string]time.Time `json:"muted,omitempty"` // signals of false alarms, until when
	Analyses  []time.Time          `json:"analyses,omitempty"`
}

// news is what comes in.
type news struct {
	at      time.Time
	event   *events.Event
	log     *api.Event
	values  map[string]float64
	settled chan struct{} // for tests: everything before it was looked at
}

// Manager watches.
type Manager struct {
	// Past has what was measured.
	Past *history.History
	// Graph tells what needs what. It is asked about once a minute.
	Graph func() Graph
	// Commits lists the versions of the configuration after version n, the oldest
	// first. It is asked before each signal is judged: the event about a commit comes
	// seconds later, and only for the last of several.
	Commits func(n int) []Commit
	// Analyze starts a conversation of the assistant, and returns its id.
	Analyze Start
	// Publish tells people.
	Publish func(kind, name, text string)

	file string
	now  func() time.Time
	in   chan news

	mu       sync.Mutex
	on       bool
	c        api.Incidents
	s        state
	d        detector
	g        Graph
	commits  []Commit
	learned  time.Time
	foretold time.Time
	graphAt  time.Time
	saved    time.Time
	dropped  bool
}

// New keeps what it finds in dir.
func New(dir string) *Manager {
	return &Manager{file: filepath.Join(dir, "incidents.json"), now: time.Now, in: make(chan news, 1024), Publish: events.Publish, d: detector{lines: map[string]*line{}}}
}

// Follow takes the configuration. While the feature is off nothing stays in memory.
func (m *Manager) Follow(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	on := model.Incidents(c)
	if on {
		m.c = *c.Incidents
	}
	switch {
	case on && !m.on:
		m.load()
		m.on = true
	case !on && m.on:
		m.save()
		m.on, m.c, m.s, m.d, m.g, m.commits = false, api.Incidents{}, state{}, detector{lines: map[string]*line{}}, Graph{}, nil
		m.learned, m.foretold, m.graphAt = time.Time{}, time.Time{}, time.Time{}
	}
}

func (m *Manager) load() {
	var s state
	if err := store.ReadJSON(m.file, &s); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("earlier incidents are forgotten", "error", err)
		s = state{}
	}
	s.Incidents = slices.DeleteFunc(s.Incidents, func(i *Incident) bool { return i == nil || len(i.Signals) == 0 || slices.Contains(i.Signals, nil) })
	for _, i := range s.Incidents {
		i.since = i.Started
		for _, x := range i.Signals {
			// What still goes on is told again after a start.
			if x.Active {
				x.Active, x.Over = false, x.Last
			}
		}
	}
	if s.Muted == nil {
		s.Muted = map[string]time.Time{}
	}
	if s.Logs.Since.IsZero() {
		s.Logs.Since = m.now()
	}
	m.s = s
}

func (m *Manager) save() {
	m.saved = m.now()
	if err := store.WriteJSON(m.file, m.s); err != nil {
		slog.Error("incidents are not saved", "error", err)
	}
}

// Save keeps everything for the next start.
func (m *Manager) Save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.on {
		m.save()
	}
}

// put hands over news. Nobody waits for this, so what does not fit is left out.
func (m *Manager) put(n news) {
	m.mu.Lock()
	on := m.on
	m.mu.Unlock()
	if !on {
		return
	}
	select {
	case m.in <- n:
	default:
		m.mu.Lock()
		if !m.dropped {
			m.dropped = true
			slog.Warn("too much happens at once to look at everything for incidents")
		}
		m.mu.Unlock()
	}
}

// Event takes an event of the firewall.
func (m *Manager) Event(e events.Event) {
	if _, ok := meant(e.Kind); ok || e.Kind == "commit" {
		m.put(news{at: e.Time, event: &e})
	}
}

// Log takes a message of a service.
func (m *Manager) Log(e api.Event) {
	if e.Kind != api.EventKindService || e.Part == nil || e.Text == nil || e.Level == nil || *e.Level == api.EventLevelInfo {
		return
	}
	switch *e.Part {
	case api.LogPartChanges, api.LogPartIncidents:
		return
	}
	m.put(news{at: e.Time, log: &e})
}

// Measured takes measurements by their names in the history.
func (m *Manager) Measured(now time.Time, values map[string]float64) {
	m.put(news{at: now, values: values})
}

// Run looks at everything until ctx ends.
func (m *Manager) Run(done <-chan struct{}) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case n := <-m.in:
			m.take(n)
		case <-t.C:
			m.tick()
		}
	}
}

func (m *Manager) take(n news) {
	if n.settled != nil {
		close(n.settled)
		return
	}
	m.catchUp()
	if n.event != nil && n.event.Kind == "commit" {
		// Going back to an earlier version is no new one, but changes what needs what.
		m.mu.Lock()
		m.graphAt = time.Time{}
		m.mu.Unlock()
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		return
	}
	switch {
	case n.event != nil:
		m.event(*n.event)
	case n.log != nil:
		e := n.log
		if s, ok := m.s.Logs.see(string(*e.Part), *e.Text, *e.Level == api.EventLevelError, n.at); ok {
			m.signal(s)
		}
	case n.values != nil:
		spreads := width[cmp.Or(model.Word(m.c.Sensitivity), api.IncidentsSensitivityNormal)]
		found, over := m.d.look(n.at, n.values, spreads)
		for _, s := range found {
			m.signal(s)
		}
		for _, s := range over {
			m.over(func(x *Signal) bool { return x.key() == s.key() }, n.at)
		}
	}
}

// catchUp learns about the commits since the last time. Only Run calls it.
func (m *Manager) catchUp() {
	m.mu.Lock()
	on, last := m.on, 0
	if n := len(m.commits); n > 0 {
		last = m.commits[n-1].Version
	}
	m.mu.Unlock()
	if !on || m.Commits == nil {
		return
	}
	found := m.Commits(last) // it asks the engine, so it must not hold the lock
	if len(found) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.on {
		m.commits = append(m.commits, found...)
		m.commits = slices.Clone(m.commits[max(0, len(m.commits)-20):])
		m.graphAt = time.Time{}
	}
}

func (m *Manager) event(e events.Event) {
	w, _ := meant(e.Kind)
	on := w.on
	if !w.whole {
		on = On(w.on, e.Name)
		if w.on == onDevice {
			on = m.g.device(e.Name)
		} else if part, ok := traffic.PartOfUnit(e.Name); ok && w.on == onService {
			on = On(w.on, string(part)) // as messages of the same service say it
		}
	}
	// Several fans or drives are all parts of the machine.
	sub := ""
	if w.whole {
		sub = e.Name
	}
	if w.over != "" {
		m.over(func(x *Signal) bool { return x.Source == fromEvent && w.ends(x.Kind) && x.On == on && x.Sub == sub }, e.Time)
		return
	}
	m.signal(Signal{Time: e.Time, Last: e.Time, Source: fromEvent, Kind: e.Kind, On: on, Sub: sub, Text: e.Text, Severity: w.severity, Count: 1, lasts: w.lasts, category: w.category})
}

// over ends signals.
func (m *Manager) over(which func(*Signal) bool, at time.Time) {
	for _, i := range m.s.Incidents {
		for _, x := range i.Signals {
			if x.Active && which(x) {
				x.Active, x.Over = false, at
			}
		}
	}
}

// signal puts a signal where it belongs.
func (m *Manager) signal(s Signal) {
	s.Active = s.lasts
	var homes []*Incident
	for _, i := range m.s.Incidents {
		switch {
		case m.repeats(i, s):
			return
		case m.belongs(i, s):
			homes = append(homes, i)
		}
	}
	if len(homes) == 0 {
		i := &Incident{ID: strings.ToLower(rand.Text()[:12]), Category: s.category, Signals: []*Signal{&s}, Started: s.Time, Last: s.Last, since: m.now()}
		m.s.Incidents = append(m.s.Incidents, i)
		if len(m.s.Incidents) > maxIncidents {
			m.s.Incidents = m.s.Incidents[1:]
		}
		m.judge(i)
		return
	}
	// A signal can show that two incidents are one.
	first := homes[0]
	for _, i := range homes[1:] {
		first.Signals = append(first.Signals, i.Signals...)
		first.Told = first.Told || i.Told
		first.Conversation = cmp.Or(first.Conversation, i.Conversation)
		first.Verdict = cmp.Or(first.Verdict, i.Verdict)
		m.s.Incidents = slices.DeleteFunc(m.s.Incidents, func(x *Incident) bool { return x == i })
	}
	first.Signals = append(first.Signals, &s)
	m.judge(first)
}

// repeats notes that a signal came again. An incident that was over goes on then.
func (m *Manager) repeats(i *Incident, s Signal) bool {
	if !i.open() && s.Time.Sub(i.Ended) > again {
		return false
	}
	for _, x := range i.Signals {
		if x.key() != s.key() {
			continue
		}
		x.Count++
		x.Last, x.Text, x.Value, x.Active, x.Over = s.Last, s.Text, s.Value, s.Active, time.Time{}
		i.Ended = time.Time{}
		m.judge(i)
		return true
	}
	return false
}

// belongs reports whether a signal has to do with an open incident.
func (m *Manager) belongs(i *Incident, s Signal) bool {
	if !i.open() || s.Time.Sub(i.Last) > together && !slices.ContainsFunc(i.Signals, func(x *Signal) bool { return x.Active && x.Severity > weak }) {
		return false
	}
	for _, x := range i.Signals {
		if x.On == Machine || s.On == Machine {
			// Everything needs the firewall, and it has many parts. So its trouble only
			// counts for what happens at about the same time, and a fan has nothing to
			// do with a power cut.
			if x.On == s.On && i.Category != s.category || s.Time.Sub(x.Last) > together {
				continue
			}
		}
		if m.g.related(x.On, s.On) {
			return true
		}
	}
	// Two things that stop within minutes of each other, and need the same, have
	// the same cause, also when that says nothing itself.
	if !s.lasts || s.Time.Sub(i.Last) > together/2 {
		return false
	}
	return slices.ContainsFunc(i.Signals, func(x *Signal) bool { return x.Active && m.g.shared(x.On, s.On) != "" })
}

func (m *Manager) tick() {
	m.catchUp()
	now := m.now()
	m.mu.Lock()
	if !m.on {
		m.mu.Unlock()
		return
	}
	look := now.Sub(m.graphAt) >= time.Minute
	m.mu.Unlock()
	if look && m.Graph != nil {
		g := m.Graph() // it asks others, so it must not hold the lock
		m.mu.Lock()
		m.g, m.graphAt = g, now
		m.over(func(x *Signal) bool { return g.gone(x.On) }, now)
		m.mu.Unlock()
	}
	var tell []events.Event
	var ask *Incident
	m.mu.Lock()
	if !m.on {
		m.mu.Unlock()
		return
	}
	if m.Past != nil && now.Sub(m.learned) >= learnEvery && len(m.d.lines) > 0 {
		m.learned = now
		m.d.learn(m.Past, now)
	}
	if m.Past != nil && now.Sub(m.foretold) >= time.Hour {
		m.foretold = now
		m.foretell(now)
	}
	for _, i := range m.s.Incidents {
		if !i.open() {
			continue
		}
		m.judge(i)
		m.finish(i, now)
		if !i.Told && i.Decision == api.IncidentDecisionAlert && i.adds() && now.Sub(i.since) >= settle {
			i.Told = true
			tell = append(tell, events.Event{Kind: "incident", Name: i.ID, Text: i.Title + ". " + i.Cause})
		} else if i.Told && !i.open() {
			i.Told = false // it is told again if it comes back
			tell = append(tell, events.Event{Kind: "incident-over", Name: i.ID, Text: i.Title + " is over"})
		}
		if ask == nil && m.mayAnalyze(i, now) {
			ask = i
		}
	}
	m.s.Incidents = slices.DeleteFunc(m.s.Incidents, func(i *Incident) bool { return !i.open() && now.Sub(i.Ended) > keepIncidents })
	maps.DeleteFunc(m.s.Muted, func(_ string, t time.Time) bool { return now.After(t) })
	if now.Sub(m.saved) >= saveEvery {
		m.save()
	}
	var id string
	if ask != nil {
		m.s.Analyses = append(m.s.Analyses, now)
		id = ask.ID
	}
	m.mu.Unlock()
	for _, e := range tell {
		m.Publish(e.Kind, e.Name, e.Text)
	}
	if id != "" {
		if _, err := m.Ask(id, m.Analyze); err != nil {
			slog.Warn("the assistant does not look at an incident", "error", err)
		}
	}
}

// adds reports whether an incident says more than the event that it began with, of
// which people hear anyway.
func (i *Incident) adds() bool {
	return len(i.Signals) > 1 || i.Related || i.Signals[0].Source != fromEvent
}

// foretell puts what will go wrong next to what does.
func (m *Manager) foretell(now time.Time) {
	hold := map[string]bool{}
	for _, s := range forecast(m.Past, now) {
		hold[s.key()] = true
		if !m.active(s.key()) {
			m.signal(s)
		}
	}
	m.over(func(x *Signal) bool { return x.Source == fromForecast && !hold[x.key()] }, now)
}

func (m *Manager) active(key string) bool {
	return slices.ContainsFunc(m.s.Incidents, func(i *Incident) bool {
		return slices.ContainsFunc(i.Signals, func(x *Signal) bool { return x.Active && x.key() == key })
	})
}

// finish ends an incident when nothing goes on and nothing new came for a while.
func (m *Manager) finish(i *Incident, now time.Time) {
	end := i.Last
	for _, x := range i.Signals {
		if x.Active {
			return
		}
		if x.Over.After(end) {
			end = x.Over
		}
	}
	if now.Sub(end) >= together {
		i.Ended = end
	}
}

func (m *Manager) mayAnalyze(i *Incident, now time.Time) bool {
	if m.Analyze == nil || model.Word(m.c.Analysis) != api.IncidentsAnalysisAutomatic || !i.Analyze || !i.open() || i.Conversation != "" || now.Sub(i.since) < settle+30*time.Second {
		return false
	}
	m.s.Analyses = slices.DeleteFunc(m.s.Analyses, func(t time.Time) bool { return now.Sub(t) > 24*time.Hour })
	// One that failed, such as while the service is away, waits before the next.
	return len(m.s.Analyses) < maxAnalyses && (len(m.s.Analyses) == 0 || now.Sub(m.s.Analyses[len(m.s.Analyses)-1]) >= 5*time.Minute)
}

func (m *Manager) find(id string) *Incident {
	if n := slices.IndexFunc(m.s.Incidents, func(i *Incident) bool { return i.ID == id }); n >= 0 {
		return m.s.Incidents[n]
	}
	return nil
}

// Ask lets the assistant look at an incident. start begins its conversation.
func (m *Manager) Ask(id string, start Start) (string, error) {
	m.mu.Lock()
	i := m.find(id)
	if i == nil {
		m.mu.Unlock()
		return "", ErrNotFound
	}
	title, question, details := "Incident: "+i.Title, i.question(), m.details(i)
	m.mu.Unlock()
	talk, err := start(title, question, details)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := m.find(id); i != nil { // it can be one with another by now
		i.Conversation = talk
		m.save()
	}
	return talk, nil
}

// Judge takes what somebody says about an incident.
func (m *Manager) Judge(id string, v api.IncidentVerdict) (title string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		return "", ErrOff
	}
	i := m.find(id)
	if i == nil {
		return "", ErrNotFound
	}
	i.Verdict = v
	for _, x := range i.Signals {
		if v == api.IncidentVerdictFalseAlarm {
			m.s.Muted[x.key()] = m.now().Add(mutedFor)
		} else {
			delete(m.s.Muted, x.key())
		}
	}
	m.judge(i)
	m.save()
	return i.Title, nil
}
