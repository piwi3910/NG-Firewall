// Package alert notices when something needs attention and tells people about
// it by email or webhook.
package alert

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

const (
	keepEvents = 100
	// A message about a lost connection can only leave when it is back.
	giveUp     = 24 * time.Hour
	firstRetry = 15 * time.Second
	lastRetry  = 15 * time.Minute
	maxWaiting = 200
)

type event struct {
	api.AlertEvent
	name string
}

type delivery struct {
	target string
	event  *event
	next   time.Time
	wait   time.Duration
}

// Manager keeps recent events and sends messages about them.
type Manager struct {
	send func(ctx context.Context, a api.AlertTarget, e api.AlertEvent) error

	mu      sync.Mutex
	targets []api.AlertTarget
	events  []*event // oldest first
	queue   []*delivery
	poke    chan struct{}
}

// New creates a manager. Run sends its messages.
func New() *Manager { return &Manager{send: Send, poke: make(chan struct{}, 1)} }

// Follow uses the targets of c from now on.
func (m *Manager) Follow(_ context.Context, c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targets = slices.DeleteFunc(slices.Clone(model.List(c.Alerts)), func(a api.AlertTarget) bool { return model.Bool(a.Disabled) })
	m.queue = slices.DeleteFunc(m.queue, func(d *delivery) bool { return m.target(d.target) == nil })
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
var over = []string{"-up", "-over", "-running", "-online", "-back"}

// wants reports whether a target asked for events of the given kind. A target
// that chose link gets link-down and link-up.
func wants(t api.AlertTarget, kind string) bool {
	chosen := model.List(t.Events)
	return len(chosen) == 0 || slices.ContainsFunc(chosen, func(c api.AlertTargetEvents) bool {
		return kind == string(c) || strings.HasPrefix(kind, string(c)+"-")
	})
}

// Receive takes an event from the package events.
func (m *Manager) Receive(ev events.Event) {
	e := &event{api.AlertEvent{Time: ev.Time, Event: ev.Kind, Message: ev.Text}, ev.Name}
	if slices.ContainsFunc(over, func(s string) bool { return strings.HasSuffix(ev.Kind, s) }) {
		e.AlertEvent.Resolved = model.Ptr(true)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	m.events = m.events[max(0, len(m.events)-keepEvents):]
	for _, t := range m.targets {
		if wants(t, ev.Kind) {
			m.queue = append(m.queue, &delivery{target: t.Name, event: e})
		}
	}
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

// Run sends messages until ctx ends. A message that fails is tried again.
func (m *Manager) Run(ctx context.Context) {
	for {
		m.mu.Lock()
		var next *delivery
		for _, d := range m.queue {
			if next == nil || d.next.Before(next.next) {
				next = d
			}
		}
		var t api.AlertTarget
		wait := time.Hour
		if next != nil {
			wait = time.Until(next.next)
			if x := m.target(next.target); x != nil {
				t = *x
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
		m.deliver(ctx, next, t)
		if ctx.Err() != nil {
			return
		}
	}
}

func (m *Manager) deliver(ctx context.Context, d *delivery, t api.AlertTarget) {
	err := m.send(ctx, t, d.event.AlertEvent)
	m.mu.Lock()
	defer m.mu.Unlock()
	drop := func() { m.queue = slices.DeleteFunc(m.queue, func(x *delivery) bool { return x == d }) }
	if err == nil {
		d.event.Error = nil
		drop()
		return
	}
	d.event.Error = model.Ptr(d.target + ": " + err.Error())
	slog.Warn("alert not sent", "alert", d.target, "error", err)
	if time.Since(d.event.Time) > giveUp {
		drop()
		return
	}
	d.wait = min(max(d.wait*2, firstRetry), lastRetry)
	d.next = time.Now().Add(d.wait)
}

func subject(e api.AlertEvent) string {
	host, _ := os.Hostname()
	return fmt.Sprintf("[%s] %s", host, e.Message)
}

// Send delivers one message to a.
func Send(ctx context.Context, a api.AlertTarget, e api.AlertEvent) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if a.Type == api.AlertTargetTypeWebhook {
		return post(ctx, model.Str(a.Url), e)
	}
	return mailTo(ctx, a, subject(e), strings.Join([]string{
		e.Message, "", "Time: " + e.Time.Format("2006-01-02 15:04:05 -0700"), "Event: " + e.Event, "",
	}, "\r\n"))
}
