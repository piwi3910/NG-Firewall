package monitor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// An action that turns something on or off changes the configuration, so that it holds
// after a restart and everybody sees it. That is a commit, which has to wait while another
// one is not confirmed. So these wait in a queue, in their order.

// Change commits a change of the configuration for an action.
type Change func(ctx context.Context, user, comment string, change func(c *model.Config) error) error

// turning is what one trigger turns on and off, in one commit.
type turning struct {
	by      string // such as "schedule night"
	actions []api.Action
}

// Switched is something that an action turned on or off. It is forgotten once it is back.
type Switched struct {
	List string    `json:"list"`
	ID   string    `json:"id"`
	On   bool      `json:"on"`
	By   string    `json:"by"`
	Time time.Time `json:"time"`
}

// mostTurnings keeps a queue that cannot empty from growing. The oldest count least.
const mostTurnings = 100

// by names what ran an action, from the kind of its event.
func by(kind, name string) string {
	kind, _, _ = strings.Cut(kind, "-")
	return kind + " " + name
}

// turn puts t in the queue, which a goroutine of its own works off.
func (m *Manager) turn(t turning) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.queue = append(m.queue, t)
	if n := len(m.queue) - mostTurnings; n > 0 {
		m.queue = slices.Delete(m.queue, 1, 1+n) // the first may be at work
	}
	if len(m.queue) == 1 {
		go m.turnAll(m.ctx)
	}
}

func (m *Manager) turnAll(ctx context.Context) {
	for {
		m.mu.Lock()
		t := m.queue[0]
		m.mu.Unlock()
		err := m.turnNow(ctx, t)
		if errors.Is(err, engine.ErrPending) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(m.again):
			}
			continue
		}
		if err != nil {
			slog.Error("action failed", "because", t.by, "error", err)
			events.Publish("fault", t.by, fmt.Sprintf("The %s could not turn something on or off: %v", t.by, err))
		}
		m.mu.Lock()
		m.queue = m.queue[1:]
		left := len(m.queue)
		m.mu.Unlock()
		if left == 0 {
			return
		}
	}
}

func (m *Manager) turnNow(ctx context.Context, t turning) error {
	if m.Change == nil {
		return errors.New("this firewall cannot change its configuration now")
	}
	m.mu.Lock()
	c, before := m.entered, slices.Clone(m.switched)
	m.mu.Unlock()
	var did []string
	var changed []Switched
	for _, a := range t.actions {
		on, list := a.Type == api.ActionTypeTurnOn, model.SwitchList(string(*a.Kind))
		id, off, ok := model.EntryAt(c, list, model.Str(a.Item))
		if !ok || off != on {
			continue
		}
		words := map[bool]string{true: "on", false: "off"}
		did = append(did, fmt.Sprintf("turned %s %s %s", words[on], strings.ReplaceAll(string(*a.Kind), "-", " "), *a.Item))
		// What goes back to how somebody left it is no longer switched by anything.
		if slices.ContainsFunc(before, func(o Switched) bool { return o.List == list && o.ID == id }) {
			continue
		}
		changed = append(changed, Switched{List: list, ID: id, On: on, By: t.by, Time: time.Now()})
	}
	if len(did) == 0 {
		return nil
	}
	text := strings.Join(did, ", ")
	err := m.Change(ctx, t.by, strings.ToUpper(text[:1])+text[1:], func(c *model.Config) error {
		for _, a := range t.actions {
			if err := model.Turn(c, model.SwitchList(string(*a.Kind)), model.Str(a.Item), a.Type == api.ActionTypeTurnOn); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, engine.ErrNoChanges) {
		return nil
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.switched = append(m.switched, changed...)
	m.saveSwitched()
	return nil
}

// Entered is part of engine.Entered. Whoever changes something by hand takes over.
func (m *Manager) Entered(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entered = c
	n := len(m.switched)
	m.switched = slices.DeleteFunc(m.switched, func(x Switched) bool {
		_, off, ok := model.EntryCalled(c, x.List, x.ID)
		return !ok || off == x.On
	})
	if len(m.switched) != n {
		m.saveSwitched()
	}
}

// saveSwitched is called with mu held.
func (m *Manager) saveSwitched() {
	if m.File == "" {
		return
	}
	if err := store.WriteJSON(m.File, m.switched); err != nil {
		slog.Error("what actions turned on or off is not saved", "error", err)
	}
}

// Switched lists what is on or off because of an action.
func (m *Manager) Switched() []api.Switched {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.Switched{}
	for _, x := range m.switched {
		if name, _, ok := model.EntryCalled(m.entered, x.List, x.ID); ok {
			out = append(out, api.Switched{Path: append(strings.Split(x.List, "."), name), On: x.On, By: x.By, Time: x.Time})
		}
	}
	return out
}

// SwitchedBy reports whether something is still on or off because of this monitor or rule.
// Then it was down when the firewall, or its test, started again.
func (m *Manager) SwitchedBy(kind, name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.switchedBy(by(kind, name))
}

func (m *Manager) switchedBy(by string) bool {
	return slices.ContainsFunc(m.switched, func(x Switched) bool { return x.By == by })
}
