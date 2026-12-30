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
	m.targets = slices.DeleteFunc(slices.Clone(model.All(c.Alerts)), func(a api.AlertTarget) bool { return model.Bool(a.Disabled) })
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

// Event reports something of the given kind about name, in one sentence.
func (m *Manager) Event(kind, name, text string) { m.add(kind, name, text, false) }

// Resolved reports that a problem is over.
func (m *Manager) Resolved(kind, name, text string) { m.add(kind, name, text, true) }

func (m *Manager) add(kind, name, text string, resolved bool) {
	e := &event{api.AlertEvent{Time: time.Now(), Event: kind, Message: text}, name}
	if resolved {
		e.AlertEvent.Resolved = &resolved
	}
	slog.Info("event", "kind", kind, "name", name, "text", text)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
	m.events = m.events[max(0, len(m.events)-keepEvents):]
	for _, t := range m.targets {
		if t.Events == nil || len(*t.Events) == 0 || slices.Contains(*t.Events, api.AlertTargetEvents(kind)) {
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
	if a.Type == api.Webhook {
		return post(ctx, model.Str(a.Url), e)
	}
	return mailTo(ctx, a, subject(e), strings.Join([]string{
		e.Message, "", "Time: " + e.Time.Format("2006-01-02 15:04:05 -0700"), "Event: " + e.Event, "",
	}, "\r\n"))
}
