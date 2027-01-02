package controllers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Turning interfaces of linked devices on and off, and restarting devices, by hand
// and by actions. An action often runs just when something is wrong, so what it
// asks for waits until the device answers.

const (
	lockedAddress = "this firewall reaches the device there, and could not turn it on again"
	lockedLeads   = "it leads to this firewall or to other equipment, so turning it off could cut off a part of the network"
)

const (
	tryEvery   = 15 * time.Second
	switchLast = time.Hour
	rebootLast = 10 * time.Minute // later, nobody expects it any more
	// settled is when a controller surely tells about a change.
	settled = 5 * time.Minute
)

// final is a failure that does not go away by itself.
type final struct{ error }

func (e *final) Unwrap() error { return e.error }

// order is what an action asks for.
type order struct {
	Key    string    `json:"interface"` // as in the action
	On     bool      `json:"on"`
	By     string    `json:"by"` // such as "watchdog line"
	Time   time.Time `json:"time"`
	Tried  bool      `json:"tried,omitempty"` // it may have worked already
	reboot bool      // of the device in Key
	number int
	failed string
}

// turned is an interface that an action turned on or off. It is forgotten once it
// is back, or once somebody else changes it.
type turned struct {
	ID   string    `json:"interface"`
	On   bool      `json:"on"`
	By   string    `json:"by"`
	Time time.Time `json:"time"`
}

// orders is the state that survives a restart, by controller.
type orders struct {
	Waiting map[string][]order  `json:"waiting"`
	Turned  map[string][]turned `json:"turned"`
}

func portName(p Port) string {
	label := p.ID
	if _, err := strconv.Atoi(p.ID); err == nil {
		label = "Port " + p.ID
	}
	return cmp.Or(p.Name, label)
}

// gather adds the ports and wireless networks to the interfaces.
func (f *Facts) gather() {
	for _, e := range f.Equipment {
		for _, p := range e.Ports {
			if !p.CanSwitch {
				continue
			}
			i := Interface{ID: e.MAC + "/" + p.ID, Name: portName(p), Kind: api.ControllerInterfaceKindPort, Equipment: e.MAC, Port: p.ID, Enabled: p.Enabled, Up: model.Ptr(p.Up)}
			if p.Leads {
				i.Locked = lockedLeads
			}
			f.Interfaces = append(f.Interfaces, i)
		}
	}
	for _, w := range f.Wifi {
		i := Interface{ID: "wifi/" + w.ID, Name: w.Name, Kind: api.ControllerInterfaceKindWifi, Wifi: w.ID, Enabled: w.Enabled}
		if len(f.Equipment) == 1 {
			i.Equipment = f.Equipment[0].MAC
		}
		f.Interfaces = append(f.Interfaces, i)
	}
}

// find finds an interface by its ID, or by its name if only one has it.
func (f Facts) find(key string) (*Interface, error) {
	var found []*Interface
	for n := range f.Interfaces {
		i := &f.Interfaces[n]
		if i.ID == key {
			return i, nil
		}
		names := []string{i.Name, i.Port}
		for _, e := range f.Equipment {
			if e.MAC == i.Equipment {
				names = append(names, e.Name+" "+i.Name, e.Name+" "+i.Port)
			}
		}
		if key != "" && slices.ContainsFunc(names, func(s string) bool { return strings.EqualFold(s, key) }) {
			found = append(found, i)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("there is no interface %q", key)
	case 1:
		return found[0], nil
	}
	return nil, fmt.Errorf("several interfaces are called %q. Use the ID of one, such as %s", key, found[0].ID)
}

// device finds equipment by its hardware address or name. Without one it is the
// only device.
func (f Facts) device(key string) (*Equipment, error) {
	var found []*Equipment
	for i := range f.Equipment {
		e := &f.Equipment[i]
		if key != "" && (e.MAC == key || e.MAC == mac(key)) {
			return e, nil
		}
		if key == "" || strings.EqualFold(e.Name, key) {
			found = append(found, e)
		}
	}
	switch {
	case len(found) == 1:
		return found[0], nil
	case len(found) == 0:
		return nil, fmt.Errorf("there is no device %q", key)
	case key == "":
		return nil, errors.New("this controller has several devices. Say which one")
	}
	return nil, fmt.Errorf("several devices are called %q. Use the hardware address", key)
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// turn turns an interface on or off, and checks that it did. tried tells that the
// device got the command.
func turn(ctx context.Context, l Link, f Facts, w Want, key string, on bool) (i Interface, tried bool, err error) {
	x, err := f.find(key)
	if err != nil {
		return i, false, err
	}
	if i = *x; i.Enabled == on {
		return i, false, nil
	}
	if !on && i.Locked != "" {
		return i, false, &final{fmt.Errorf("%s stays on: %s", i.Name, i.Locked)}
	}
	if err := l.Switch(ctx, f, i, on); errors.Is(err, ErrUnsupported) || errors.Is(err, errNeedsAccount) {
		return i, false, &final{err}
	} else if err != nil {
		return i, true, err
	}
	for range 5 {
		var next Facts
		if next, err = l.Facts(ctx); err == nil {
			next.mark(w)
			if now, missing := next.find(i.ID); missing == nil && now.Enabled == on {
				return i, true, nil
			}
		}
		if !pause(ctx) {
			break
		}
	}
	if err != nil {
		return i, true, fmt.Errorf("the device got the change, but does not answer since: %w", err)
	}
	return i, true, errors.New("the device accepted the change, but still has the old setting")
}

// Switch turns an interface on or off now, for a person. That ends what actions did
// with it.
func (m *Manager) Switch(ctx context.Context, x api.Controller, w Want, key string, on bool) error {
	defer m.Again()
	return m.With(ctx, x, w, func(ctx context.Context, l Link, f Facts) error {
		i, _, err := turn(ctx, l, f, w, key, on)
		if err != nil {
			return err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.orders.Waiting[x.Name] = slices.DeleteFunc(m.orders.Waiting[x.Name], func(o order) bool {
			y, err := f.find(o.Key)
			return !o.reboot && err == nil && y.ID == i.ID
		})
		m.orders.Turned[x.Name] = slices.DeleteFunc(m.orders.Turned[x.Name], func(t turned) bool { return t.ID == i.ID })
		return m.saveOrders()
	})
}

// Restart restarts a device now.
func (m *Manager) Restart(ctx context.Context, x api.Controller, w Want, device string) error {
	defer m.Again()
	return m.With(ctx, x, w, func(ctx context.Context, l Link, f Facts) error { return restart(ctx, l, f, device) })
}

// restart never fails twice: a device that got the command may be on its way.
func restart(ctx context.Context, l Link, f Facts, device string) error {
	e, err := f.device(device)
	if err != nil {
		return err
	}
	if !e.CanRestart {
		err = ErrUnsupported
	} else {
		err = l.Restart(ctx, *e)
	}
	if errors.Is(err, ErrUnsupported) {
		err = fmt.Errorf("this firewall cannot restart %s, because its API does not offer that", e.Name)
	}
	if err != nil {
		return &final{err}
	}
	return nil
}

// Act takes an action for a linked device. by is such as "watchdog line". It returns
// at once, and the work goes on until the device answers.
func (m *Manager) Act(by string, a api.Action) {
	o := order{Key: model.Str(a.DeviceInterface), On: a.Type == api.ActionTypeDeviceInterfaceOn, By: by, Time: time.Now()}
	if a.Type == api.ActionTypeDeviceReboot {
		o.Key, o.reboot = model.Str(a.Device), true
	}
	name := model.Str(a.Controller)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.count++
	o.number = m.count
	list := m.orders.Waiting[name]
	same := func(x order) bool { return x.reboot == o.reboot && m.id(name, x) == m.id(name, o) }
	if o.reboot && slices.ContainsFunc(list, same) {
		return
	}
	// Only the latest wish for an interface counts.
	m.orders.Waiting[name] = append(slices.DeleteFunc(list, same), o)
	if err := m.saveOrders(); err != nil {
		slog.Error("what actions want from a device is not saved", "name", name, "error", err)
	}
	m.work(name)
}

// id makes the same interface equal, whether by name or by ID. It is called with
// mu held.
func (m *Manager) id(controller string, o order) string {
	if e := m.entries[controller]; e != nil && !o.reboot {
		if i, err := e.facts.find(o.Key); err == nil {
			return i.ID
		}
	}
	return o.Key
}

// SwitchedBy tells whether an interface is still on or off because of a rule, or
// will be.
func (m *Manager) SwitchedBy(kind, name string) bool {
	by := kind + " " + name
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.orders.Turned {
		if slices.ContainsFunc(l, func(t turned) bool { return t.By == by }) {
			return true
		}
	}
	for _, l := range m.orders.Waiting {
		if slices.ContainsFunc(l, func(o order) bool { return o.By == by && !o.reboot }) {
			return true
		}
	}
	return false
}

// Renamed is part of engine.OnRename.
func (m *Manager) Renamed(all []model.Renamed) {
	m.mu.Lock()
	defer m.mu.Unlock()
	blocked, waiting, done, changed := map[string][]string{}, map[string][]order{}, map[string][]turned{}, false
	// Names can change places, so all go out before any goes in.
	for _, r := range all {
		if r.Collection != "controllers" || r.Shared != "" {
			continue
		}
		changed = true
		blocked[r.To], waiting[r.To], done[r.To] = m.blocked[r.From], m.orders.Waiting[r.From], m.orders.Turned[r.From]
		delete(m.blocked, r.From)
		delete(m.orders.Waiting, r.From)
		delete(m.orders.Turned, r.From)
	}
	if !changed {
		return
	}
	for n := range blocked {
		if len(blocked[n]) > 0 {
			m.blocked[n] = blocked[n]
		}
		if len(waiting[n]) > 0 {
			m.orders.Waiting[n] = waiting[n]
			m.work(n)
		}
		if len(done[n]) > 0 {
			m.orders.Turned[n] = done[n]
		}
	}
	if err := errors.Join(m.saveOrders(), store.WriteJSON(m.path, m.blocked)); err != nil {
		slog.Error("the new names of controllers are not saved", "error", err)
	}
}

// saveOrders is called with mu held. A restart is not saved: after one of the
// firewall, nobody expects it any more.
func (m *Manager) saveOrders() error {
	keep := orders{map[string][]order{}, map[string][]turned{}}
	for n, l := range m.orders.Waiting {
		for _, o := range l {
			if !o.reboot {
				keep.Waiting[n] = append(keep.Waiting[n], o)
			}
		}
	}
	for n, l := range m.orders.Turned {
		if len(l) > 0 {
			keep.Turned[n] = l
		}
	}
	return store.WriteJSON(m.ordersPath, keep)
}

// work starts working on what waits for a controller, unless that is going on. It
// is called with mu held.
func (m *Manager) work(name string) {
	if m.ctx == nil || m.busy[name] || len(m.orders.Waiting[name]) == 0 {
		return
	}
	m.busy[name] = true
	go m.workOff(m.ctx, name)
}

func (m *Manager) workOff(ctx context.Context, name string) {
	for {
		m.mu.Lock()
		now := slices.Clone(m.orders.Waiting[name])
		if len(now) == 0 {
			delete(m.busy, name)
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
		later := false
		for _, o := range now {
			if ctx.Err() != nil {
				return
			}
			later = !m.obey(ctx, name, o) || later
		}
		if !later {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(m.tryAgain):
		}
	}
}

// obey does what an action asked for. It returns false if that has to wait.
func (m *Manager) obey(ctx context.Context, name string, o order) bool {
	m.mu.Lock()
	ours := slices.ContainsFunc(m.orders.Waiting[name], func(x order) bool { return x.number == o.number })
	m.mu.Unlock()
	if !ours {
		return true // something newer took its place
	}
	if !m.Active() {
		return false
	}
	c, _ := m.Running()
	at := slices.IndexFunc(model.List(c.Controllers), func(x api.Controller) bool { return x.Name == name && !model.Bool(x.Disabled) })
	if at < 0 && time.Since(o.Time) < time.Minute {
		return false // a new name may be about to come into force
	} else if at < 0 {
		m.finish(name, o, errors.New("it is not linked any more"))
		return true
	}
	x := model.List(c.Controllers)[at]
	what, last := "restart "+or(o.Key, "the device"), rebootLast
	if !o.reboot {
		what, last = fmt.Sprintf("turn %s %s", onOff(o.On), o.Key), switchLast
	}
	var i Interface
	var tried bool
	w := m.Want(c, x)
	err := m.With(ctx, x, w, func(ctx context.Context, l Link, f Facts) (err error) {
		if o.reboot {
			return restart(ctx, l, f, o.Key)
		}
		i, tried, err = turn(ctx, l, f, w, o.Key, o.On)
		return err
	})
	if ctx.Err() != nil {
		return false
	}
	var never *final
	if err != nil && !errors.As(err, &never) && time.Since(o.Time) < last {
		m.mu.Lock()
		for n := range m.orders.Waiting[name] {
			if y := &m.orders.Waiting[name][n]; y.number == o.number {
				if y.failed != err.Error() {
					slog.Warn("an action waits for a device", "name", name, "because", o.By, "error", err)
				}
				y.Tried, y.failed = y.Tried || tried, err.Error()
			}
		}
		_ = m.saveOrders()
		m.mu.Unlock()
		return false
	}
	if err != nil {
		err = fmt.Errorf("could not %s: %w", what, err)
	} else if o.reboot {
		events.Publish("controller", name, fmt.Sprintf("%s restarts %s", sentenceBy(o.By), or(o.Key, name)))
	} else if tried || o.Tried {
		m.note(name, i, o)
		events.Publish("controller", name, fmt.Sprintf("%s turned %s %s", sentenceBy(o.By), onOff(o.On), i.Name))
	}
	m.finish(name, o, err)
	m.Again()
	return true
}

func sentenceBy(by string) string {
	if by == "" {
		return "An action"
	}
	return strings.ToUpper(by[:1]) + by[1:]
}

// note remembers who turned an interface on or off. What goes back to how somebody
// left it is no longer switched by anything.
func (m *Manager) note(name string, i Interface, o order) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.orders.Turned[name]
	at := slices.IndexFunc(l, func(t turned) bool { return t.ID == i.ID })
	switch {
	case at < 0:
		l = append(l, turned{i.ID, o.On, o.By, time.Now()})
	case l[at].On != o.On:
		l = slices.Delete(l, at, at+1)
	}
	m.orders.Turned[name] = l
}

// finish ends an order, unless a newer one took its place.
func (m *Manager) finish(name string, o order, err error) {
	m.mu.Lock()
	m.orders.Waiting[name] = slices.DeleteFunc(m.orders.Waiting[name], func(x order) bool { return x.number == o.number })
	if len(m.orders.Waiting[name]) == 0 {
		delete(m.orders.Waiting, name)
	}
	failure := m.saveOrders()
	m.mu.Unlock()
	if failure != nil {
		slog.Error("what actions did with a device is not saved", "name", name, "error", failure)
	}
	if err != nil {
		slog.Error("action failed", "because", o.By, "name", name, "error", err)
		events.Publish("fault", name, fmt.Sprintf("%s: %v", sentenceBy(o.By), err))
	}
}

// compare forgets what somebody changed on the device itself. It is called with mu
// held.
func (m *Manager) compare(name string, f Facts) {
	l := m.orders.Turned[name]
	n := len(l)
	l = slices.DeleteFunc(l, func(t turned) bool {
		i, err := f.find(t.ID)
		return err == nil && i.Enabled != t.On && time.Since(t.Time) > settled
	})
	if len(l) != n {
		m.orders.Turned[name] = l
		_ = m.saveOrders()
	}
}

// interfaces tells about those of a controller. It is called with mu held.
func (m *Manager) interfaces(name string, f Facts) []api.ControllerInterface {
	out := []api.ControllerInterface{}
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	for _, i := range f.Interfaces {
		x := api.ControllerInterface{Id: i.ID, Name: i.Name, Kind: i.Kind, Equipment: text(i.Equipment), Port: text(i.Port), Wifi: text(i.Wifi), Enabled: i.Enabled, Up: i.Up}
		if i.Locked != "" {
			x.Locked = text(strings.ToUpper(i.Locked[:1]) + i.Locked[1:])
		}
		for _, t := range m.orders.Turned[name] {
			if t.ID == i.ID && t.On == i.Enabled {
				x.SwitchedBy = text(t.By)
			}
		}
		for _, o := range m.orders.Waiting[name] {
			if !o.reboot && m.id(name, o) == i.ID {
				x.Waiting, x.SwitchedBy = model.Ptr(true), text(o.By)
			}
		}
		out = append(out, x)
	}
	return out
}
