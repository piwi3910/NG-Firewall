// Package alert notices when something needs attention and tells people about
// it by email, webhook or an app on the phone.
package alert

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	keepEvents = 100
	// A message about a lost connection can only leave when it is back.
	giveUp     = 24 * time.Hour
	firstRetry = 15 * time.Second
	lastRetry  = 15 * time.Minute
	maxWaiting = 200
	saveEvery  = 10 * time.Second
	// A phone gets what happens within this time after a message in one more,
	// instead of ringing for each.
	phoneGap = 30 * time.Second
	// A service that refuses a message is left alone for longer.
	refusedRetry = time.Hour
)

type event struct{ api.AlertEvent }

type delivery struct {
	target string
	event  *event         // what people see on the page
	text   api.AlertEvent // what is sent, which a rule can change
	next   time.Time
	wait   time.Duration
}

// Manager keeps recent events and sends messages about them.
type Manager struct {
	send func(ctx context.Context, a api.AlertTarget, e []api.AlertEvent, zone *time.Location) error

	mu      sync.Mutex
	zone    *time.Location
	c       model.Config
	targets []api.AlertTarget
	last    map[string]time.Time // when a target got its last message
	events  []*event             // oldest first
	queue   []*delivery
	poke    chan struct{}
	file    string // where the events stay when the service starts again
	changed bool   // since the file was written

	rules atomic.Pointer[[]rule]
	hits  chan hit
	// Device gives the name of the device with an address, if it has one.
	Device func(ctx context.Context, address string) string
}

// New creates a manager. Run sends its messages.
func New() *Manager {
	m := &Manager{send: Send, zone: time.UTC, last: map[string]time.Time{}, poke: make(chan struct{}, 1), hits: make(chan hit, 4096)}
	m.rules.Store(&[]rule{})
	return m
}

// Keep loads the events that file has, and writes them there while Run runs.
func (m *Manager) Keep(file string) {
	var l []api.AlertEvent
	if err := store.ReadJSON(file, &l); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("the recent alerts are lost", "error", err)
		l = nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.file = file
	for _, e := range l {
		m.keep(&event{e})
	}
	m.changed = false
}

func (m *Manager) save() {
	m.mu.Lock()
	if m.file == "" || !m.changed {
		m.mu.Unlock()
		return
	}
	m.changed = false
	l := make([]api.AlertEvent, len(m.events))
	for i, e := range m.events {
		l[i] = e.AlertEvent
	}
	m.mu.Unlock()
	if err := store.WriteJSON(m.file, l); err != nil {
		slog.Warn("the recent alerts are not kept", "error", err)
	}
}

func (m *Manager) saveNowAndThen(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			m.save()
			return
		case <-time.After(saveEvery):
			m.save()
		}
	}
}

// Follow uses the targets of c from now on.
func (m *Manager) Follow(_ context.Context, c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.zone, m.c = model.Location(c), c
	m.targets = slices.DeleteFunc(slices.Clone(model.List(c.Alerts)), func(a api.AlertTarget) bool { return model.Bool(a.Disabled) })
	m.queue = slices.DeleteFunc(m.queue, func(d *delivery) bool { return m.target(d.target) == nil })
	m.follow(model.List(c.NotificationRules))
}

// holds reports whether one of the time ranges held at a time.
func (m *Manager) holds(during *[]string, at time.Time) bool {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	return model.Holds(c, during, at)
}

func (m *Manager) target(name string) *api.AlertTarget {
	for i := range m.targets {
		if m.targets[i].Name == name {
			return &m.targets[i]
		}
	}
	return nil
}

// over ends the kinds of events that report the end of a problem.
var over = []string{"-up", "-over", "-running", "-online", "-back", "-fast"}

// wants reports whether a target asked for events of the given kind. A target
// that chose link gets link-down and link-up.
func wants(t api.AlertTarget, kind string) bool {
	chosen := model.List(t.Events)
	return !model.Bool(t.RulesOnly) && (len(chosen) == 0 || chose(chosen, kind))
}

func chose(l []api.AlertKind, kind string) bool {
	return slices.ContainsFunc(l, func(c api.AlertKind) bool { return kind == string(c) || strings.HasPrefix(kind, string(c)+"-") })
}

// Receive takes an event from the package events.
func (m *Manager) Receive(ev events.Event) {
	e := &event{api.AlertEvent{Time: ev.Time, Event: ev.Kind, Message: ev.Text}}
	if ev.Name != "" {
		e.Name = &ev.Name
	}
	if slices.ContainsFunc(over, func(s string) bool { return strings.HasSuffix(ev.Kind, s) }) {
		e.AlertEvent.Resolved = model.Ptr(true)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keep(e)
	for _, t := range m.targets {
		if wants(t, ev.Kind) && model.Holds(m.c, t.During, ev.Time) {
			m.queue = append(m.queue, &delivery{target: t.Name, event: e, text: e.AlertEvent})
		}
	}
	m.wake()
	for _, r := range *m.rules.Load() {
		if chose(r.events, ev.Kind) {
			m.hit(hit{rule: r.Name, event: e, at: ev.Time})
		}
	}
}

func (m *Manager) keep(e *event) {
	m.events = append(m.events, e)
	m.events = m.events[max(0, len(m.events)-keepEvents):]
	m.changed = true
}

// wake makes Run look at the queue.
func (m *Manager) wake() {
	m.queue = m.queue[max(0, len(m.queue)-maxWaiting):]
	select {
	case m.poke <- struct{}{}:
	default:
	}
}

// Recent returns the last events, newest first.
func (m *Manager) Recent() []api.AlertEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.AlertEvent{}
	for _, e := range slices.Backward(m.events) {
		out = append(out, e.AlertEvent)
	}
	return out
}

// due says when d is sent.
func (m *Manager) due(d *delivery) time.Time {
	if t := m.target(d.target); t != nil && rings(*t) {
		if after := m.last[d.target].Add(phoneGap); after.After(d.next) {
			return after
		}
	}
	return d.next
}

// Run sends messages until ctx ends. A message that fails is tried again.
func (m *Manager) Run(ctx context.Context) {
	go m.watchRules(ctx)
	go m.saveNowAndThen(ctx)
	for {
		m.mu.Lock()
		var next *delivery
		var at time.Time
		for _, d := range m.queue {
			if t := m.due(d); next == nil || t.Before(at) {
				next, at = d, t
			}
		}
		var t api.AlertTarget
		var group []*delivery
		zone := m.zone
		wait := time.Hour
		if next != nil {
			wait = time.Until(at)
			if x := m.target(next.target); x != nil {
				t = *x
			}
			group = []*delivery{next}
			if rings(t) {
				group = slices.DeleteFunc(slices.Clone(m.queue), func(d *delivery) bool { return d.target != next.target })
			}
		}
		m.mu.Unlock()
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-m.poke:
			case <-time.After(wait):
			}
			continue
		}
		m.deliver(ctx, group, t, zone)
		if ctx.Err() != nil {
			return
		}
	}
}

func (m *Manager) deliver(ctx context.Context, group []*delivery, t api.AlertTarget, zone *time.Location) {
	m.mu.Lock()
	l := make([]api.AlertEvent, len(group))
	for i, d := range group {
		l[i] = d.text
	}
	m.mu.Unlock()
	err := m.send(ctx, t, l, zone)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		slog.Warn("alert not sent", "alert", group[0].target, "error", err)
	}
	some := errors.As(err, new(partly))
	if err == nil || some {
		m.last[group[0].target] = time.Now()
	}
	m.changed = true
	done := map[*delivery]bool{}
	for _, d := range group {
		if err == nil {
			d.event.Error = nil
			if to := model.List(d.event.SentTo); !slices.Contains(to, d.target) {
				d.event.SentTo = model.Ptr(append(slices.Clone(to), d.target))
			}
			done[d] = true
			continue
		}
		d.event.Error = model.Ptr(d.target + ": " + err.Error())
		if some || time.Since(d.event.Time) > giveUp {
			done[d] = true
			continue
		}
		d.wait = min(max(d.wait*2, firstRetry), lastRetry)
		if errors.As(err, new(refusal)) {
			d.wait = refusedRetry
		}
		d.next = time.Now().Add(d.wait)
	}
	m.queue = slices.DeleteFunc(m.queue, func(d *delivery) bool { return done[d] })
}

func subject(e api.AlertEvent) string {
	host, _ := os.Hostname()
	return fmt.Sprintf("[%s] %s", host, e.Message)
}

// Send delivers a message to a. Only who makes a sound gets several events in one.
func Send(ctx context.Context, a api.AlertTarget, l []api.AlertEvent, zone *time.Location) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if rings(a) {
		return toPhone(ctx, a, l, zone)
	}
	for _, e := range l {
		var err error
		switch {
		case a.Type == api.AlertTargetTypeWebhook:
			err = post(ctx, model.Str(a.Url), e)
		case a.Type == api.AlertTargetTypePagerduty:
			err = toPagerduty(ctx, a, e)
		default:
			err = Mail(ctx, a, subject(e), strings.Join([]string{
				e.Message, "", "Time: " + e.Time.In(zone).Format("2006-01-02 15:04:05 -0700"), "Event: " + e.Event, "",
			}, "\r\n"))
		}
		if err != nil {
			return err
		}
	}
	return nil
}
