// Package mobile connects 4G and 5G modems through ModemManager and lets them
// take over while the main internet connection is out.
package mobile

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Manager runs the mobile connections of the running configuration.
type Manager struct {
	// Down tells whether a monitor is down.
	Down func(monitor string) bool
	// Active tells whether this member of a cluster does the work of an
	// interface. The modem of the other one stays offline.
	Active func(iface string) bool

	publish func(kind, name, text string)

	mu    sync.Mutex
	names []string
	lines map[string]*line
	ended map[string]chan struct{} // closed once a removed line is gone
	sdwan map[string]bool          // interfaces that SD-WAN gives the internet traffic
}

// New returns a manager that is idle until Follow gets a mobile interface.
func New(down func(monitor string) bool) *Manager {
	return &Manager{Down: down, Active: func(string) bool { return true }, publish: events.Publish, lines: map[string]*line{}, ended: map[string]chan struct{}{}}
}

type line struct {
	m      *Manager
	i      api.Interface
	cancel context.CancelFunc
	done   chan struct{}
	redial chan struct{}

	status api.MobileStatus // under Manager.mu

	bus     *dbus.Conn
	path    dbus.ObjectPath
	up      bool   // the interface has the address of a data connection
	bearer  bearer // while up
	taken   bool   // all internet traffic goes here
	refused string // PIN that the card did not accept

	needed, unneeded time.Time // since when, one of them is zero
	hadOther         bool      // another connection worked once
	news             bool      // the take-over was reported
	left             []string  // interfaces that lost the traffic
	retry            time.Time // not before
	wait             time.Duration
	trouble          time.Time // since when it does not work
	told             bool
}

const (
	tick       = 2 * time.Second
	settle     = 4 * time.Second // a change of the main connection must last this long
	comeback   = 10 * time.Second
	demand     = 30 * time.Second // before an on-demand connection starts
	idle       = time.Minute      // before it ends again
	bad        = time.Minute      // before trouble is news
	firstRetry = 10 * time.Second
	lastRetry  = 5 * time.Minute
)

// Follow connects the mobile interfaces of c and ends all others.
func (m *Manager) Follow(ctx context.Context, c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.names, m.sdwan = nil, map[string]bool{}
	for _, l := range model.DefaultLines(c) {
		m.sdwan[l.Interface] = true
	}
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeMobile && !model.InterfaceOff(c, i.Name) {
			m.names = append(m.names, i.Name)
		}
	}
	keep := map[string]bool{}
	for _, i := range c.Interfaces {
		if i.Type != api.InterfaceTypeMobile || !m.Active(i.Name) || model.InterfaceOff(c, i.Name) {
			continue
		}
		keep[i.Name] = true
		old := m.lines[i.Name]
		if old != nil && reflect.DeepEqual(old.i, i) {
			continue
		}
		l := &line{m: m, i: i, done: make(chan struct{}), redial: make(chan struct{}, 1),
			status: api.MobileStatus{Name: i.Name, State: "starting"}}
		before := m.ended[i.Name] // it takes away the address, also a new one
		delete(m.ended, i.Name)
		if old != nil {
			old.cancel()
			before = old.done
		}
		var lctx context.Context
		lctx, l.cancel = context.WithCancel(ctx)
		m.lines[i.Name] = l
		go l.run(lctx, before)
	}
	for n, l := range m.lines {
		if !keep[n] {
			l.cancel()
			m.ended[n] = l.done
			delete(m.lines, n)
		}
	}
}

// Status describes the mobile connections in the order of the configuration.
func (m *Manager) Status() []api.MobileStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.MobileStatus{}
	for _, n := range m.names {
		if l := m.lines[n]; l != nil {
			out = append(out, l.status)
		} else {
			out = append(out, api.MobileStatus{Name: n, State: "in reserve"})
		}
	}
	return out
}

// Redial ends a connection and starts it again.
func (m *Manager) Redial(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.lines[name]; l != nil {
		select {
		case l.redial <- struct{}{}:
		default:
		}
	}
}

func (l *line) run(ctx context.Context, before chan struct{}) {
	defer close(l.done)
	if before != nil {
		<-before
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		l.step(ctx)
		select {
		case <-ctx.Done():
			l.end()
			return
		case <-l.redial:
			l.hangUp(ctx)
			l.retry = time.Time{}
		case <-t.C:
		}
	}
}

// end cleans up. When only this program stops, the connection stays, and the
// next start takes it over.
func (l *line) end() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	l.m.mu.Lock()
	replaced := l.m.lines[l.i.Name] != l
	l.m.mu.Unlock()
	if replaced {
		l.hangUp(ctx)
	}
	if l.bus != nil {
		l.bus.Close()
	}
}

// hangUp ends the data connection.
func (l *line) hangUp(ctx context.Context) {
	ctx, cancel := whole(ctx)
	defer cancel()
	if l.up && l.bus != nil && l.path != "" {
		if err := disconnect(ctx, l.bus, l.path); err != nil {
			slog.Warn("the modem does not disconnect", "interface", l.i.Name, "error", err)
		}
	}
	l.drop(ctx)
}

// drop stops using the interface.
func (l *line) drop(ctx context.Context) {
	if l.taken {
		_ = take(ctx, l.i.Name, l.bearer, false)
	}
	if l.up {
		tearDown(ctx, l.i.Name)
	}
	l.up, l.taken = false, false
}

// look finds out whether the main internet connection is out.
func (l *line) look(ctx context.Context) {
	l.m.mu.Lock()
	own := append([]string(nil), l.m.names...)
	l.m.mu.Unlock()
	all, live, err := others(ctx, own)
	if err != nil {
		slog.Warn("cannot read the routes", "error", err)
		return
	}
	mon := model.Str(model.Mobile(l.i).Monitor)
	need := len(live) == 0 || mon != "" && l.m.Down(mon)
	l.hadOther = l.hadOther || !need
	if len(all) > 0 {
		l.left = all
	}
	now := time.Now()
	switch {
	case need && l.needed.IsZero():
		l.needed, l.unneeded = now, time.Time{}
	case !need && l.unneeded.IsZero():
		l.needed, l.unneeded = time.Time{}, now
	}
}

func since(t time.Time, d time.Duration) bool { return !t.IsZero() && time.Since(t) >= d }

// step looks at the modem and the main connection once, and acts.
func (l *line) step(ctx context.Context) {
	l.look(ctx)
	s := api.MobileStatus{Name: l.i.Name}
	err := l.modem(ctx, &s)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		s.Error = model.Ptr(err.Error())
		if s.State == "" {
			s.State = "not working"
		}
	}
	s.Connected = l.up
	l.steer(ctx)
	s.Active = l.up && (l.taken || !l.needed.IsZero() && !l.bySdwan())
	if !l.up {
		s.Address = nil
	}
	l.set(s)
	l.report(err)
}

func (l *line) set(s api.MobileStatus) {
	l.m.mu.Lock()
	defer l.m.mu.Unlock()
	l.status = s
}

// bySdwan tells whether SD-WAN decides when internet traffic goes here.
func (l *line) bySdwan() bool {
	l.m.mu.Lock()
	defer l.m.mu.Unlock()
	return l.m.sdwan[l.i.Name]
}

// steer moves the internet traffic to the mobile connection and back.
func (l *line) steer(ctx context.Context) {
	if l.bySdwan() {
		if l.taken {
			_ = take(ctx, l.i.Name, l.bearer, false)
		}
		l.taken, l.news = false, false
		return
	}
	if l.up && !l.taken && since(l.needed, settle) {
		if err := take(ctx, l.i.Name, l.bearer, true); err != nil {
			slog.Error("the mobile connection cannot take over", "error", err)
			return
		}
		l.taken = true
		forget(ctx, l.left)
		if l.hadOther {
			l.news = true
			l.m.publish("mobile-down", l.i.Name, "The main internet connection is out. The mobile connection "+l.i.Name+" took over")
		}
	}
	if l.taken && since(l.unneeded, comeback) {
		_ = take(ctx, l.i.Name, l.bearer, false)
		l.taken = false
		forget(ctx, []string{l.i.Name})
		if l.news {
			l.news = false
			l.m.publish("mobile-up", l.i.Name, "The main internet connection is back and used again")
		}
	}
}

// report tells about trouble that lasts.
func (l *line) report(err error) {
	if err == nil {
		l.trouble = time.Time{}
		if l.told {
			l.told = false
			l.m.publish("mobile-fault-up", l.i.Name, "The mobile connection "+l.i.Name+" works again")
		}
		return
	}
	if l.trouble.IsZero() {
		l.trouble = time.Now()
	}
	if !l.told && since(l.trouble, bad) {
		l.told = true
		l.m.publish("mobile-fault-down", l.i.Name, "The mobile connection "+l.i.Name+" does not work: "+err.Error())
	}
}

// modem connects or disconnects as needed.
func (l *line) modem(ctx context.Context, s *api.MobileStatus) error {
	if l.bus == nil || !l.bus.Connected() {
		bus, err := dbus.ConnectSystemBus()
		if err != nil {
			return errors.New("the modem service cannot be reached")
		}
		l.bus = bus
	}
	quick, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	m, err := find(quick, l.bus, l.i.Name)
	if ctx.Err() != nil {
		return ctx.Err() // that says nothing about the modem, and end cleans up
	}
	if err != nil {
		s.State = "no modem"
		l.path = ""
		l.drop(ctx)
		return err
	}
	l.path = m.path
	m.describe(s)
	onDemand := model.Bool(model.Mobile(l.i).OnDemand)
	wanted := !onDemand || since(l.needed, demand)
	if onDemand && l.up {
		wanted = !since(l.unneeded, idle)
	}
	switch st := m.state(); {
	case st == stateFailed:
		l.drop(ctx)
		if get[uint32](m.modem, "StateFailedReason") == failedNoSIM {
			return errors.New("there is no SIM card in the modem")
		}
		return errors.New("the modem does not work")
	case st == stateLocked:
		l.drop(ctx)
		s.State = "locked"
		pin := model.Str(model.Mobile(l.i).Pin)
		if err := unlock(quick, l.bus, m, pin, l.refused); err != nil {
			var d dbus.Error
			if errors.As(err, &d) {
				l.refused = pin
				return errors.New("the SIM card refused the PIN")
			}
			return err
		}
		return nil
	case st == stateConnected && l.up:
		if wanted {
			s.State = "connected"
			if l.bearer.six.ask {
				_ = listen(l.i.Name, l.bearer.six) // networkd resets it at some changes
			}
			l.m.mu.Lock()
			s.Address = l.status.Address
			l.m.mu.Unlock()
			return nil
		}
		l.hangUp(ctx)
		s.State = "waiting"
		return nil
	case st == stateConnected && wanted:
		if b, ok := connected(quick, l.bus, m, l.i); ok {
			return l.use(ctx, b, s)
		}
	case l.up:
		slog.Warn("the mobile connection broke", "interface", l.i.Name)
		l.drop(ctx)
	}
	if !wanted {
		s.State = "waiting"
		if m.state() == stateConnected {
			return disconnect(quick, l.bus, m.path) // left by an earlier run
		}
		return nil
	}
	if time.Now().Before(l.retry) {
		s.State = "waiting to try again"
		l.m.mu.Lock()
		defer l.m.mu.Unlock()
		if e := l.status.Error; e != nil {
			return errors.New(*e)
		}
		return nil
	}
	s.State = "connecting"
	l.m.mu.Lock()
	s.Error = l.status.Error
	l.m.mu.Unlock()
	l.set(*s)
	s.Error = nil
	slow, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	b, err := connect(slow, l.bus, m, l.i)
	if err == nil {
		l.wait = 0
		return l.use(ctx, b, s)
	}
	l.wait = min(max(2*l.wait, firstRetry), lastRetry)
	l.retry = time.Now().Add(l.wait)
	s.State = "waiting to try again"
	return err
}

// use puts the address of the data connection on the interface.
func (l *line) use(ctx context.Context, b bearer, s *api.MobileStatus) error {
	l.up, l.bearer = true, b // also when only a part works, for the cleaning up
	if err := setUp(ctx, l.i.Name, b, model.Int(l.i.Mtu)); err != nil {
		l.hangUp(ctx)
		return err
	}
	if !l.taken {
		// An earlier run of this program can have left these routes.
		_ = take(ctx, l.i.Name, l.bearer, false)
	}
	l.retry = time.Time{}
	s.State, s.Address = "connected", model.Ptr(strings.Trim(b.address+", "+b.six.address, ", "))
	return nil
}
