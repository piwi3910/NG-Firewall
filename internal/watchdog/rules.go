// Package watchdog repairs what stopped working: its rules restart an interface, a
// container, a module or the whole firewall, and a small service of its own
// restarts a machine that hangs.
package watchdog

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// steady is how long something has to work before its attempts are forgotten.
	// Otherwise what works for a moment after each restart is restarted forever.
	steady = 10 * time.Minute
	// longest is the most time between two attempts.
	longest = time.Hour
	// settled is how long the firewall runs before a rule may restart it, so that
	// there is always time to sign in and turn the rule off.
	settled = 10 * time.Minute
	testFor = 5 * time.Second
	actFor  = 2 * time.Minute
)

// errUnknown means that there is no result yet.
var errUnknown = errors.New("no result yet")

// Do is what the rules can look at and do on this firewall.
type Do struct {
	Test          func(ctx context.Context, m api.Monitor) error
	Monitor       func(name string) (down, tested bool, err error)
	Container     func(name string) (api.ContainerStatus, bool)
	Module        func(name string) (api.ModuleStatus, bool)
	Interface     func(ctx context.Context, name string) error
	RestartPod    func(ctx context.Context, container string) error
	RestartModule func(ctx context.Context, name string) error
	Actions       func(names []string, kind, name, text string)
	// Switched reports whether something is still on or off because of a rule.
	Switched func(rule string) bool
	// Firewall restarts the machine.
	Firewall func() error
	// Hold gives a reason not to restart the machine now, such as an update.
	Hold func() string
	// Active reports whether this member of a cluster works for an interface, or
	// does what only one may do.
	Active func(iface string) bool
	// Here reports whether a container belongs on this member.
	Here func(container string) bool
}

type rule struct {
	def    api.WatchdogRule
	cancel context.CancelFunc

	state    api.WatchdogRuleStatusState
	since    time.Time
	err      error
	streak   int       // failures in a row
	good     time.Time // since when it works, zero while it does not
	attempts int
	next     time.Time
	did      string
	didAt    time.Time
	didErr   error
}

// Manager follows the rules of the running configuration.
type Manager struct {
	do      Do
	file    string // remembers the restarts of the firewall
	status  string // where the service for hangs tells its state
	publish func(kind, name, text string)
	now     func() time.Time
	uptime  func() time.Duration

	mu       sync.Mutex
	ctx      context.Context // nil until Run
	c        model.Config
	rules    map[string]*rule
	restarts []time.Time
	restart  bool // one is on its way
}

// New returns a manager that does nothing until Run. Status is the directory in which the
// service for hangs tells its state.
func New(stateDir, status string) *Manager {
	m := &Manager{file: filepath.Join(stateDir, "watchdog-restarts.json"), status: status, publish: events.Publish, now: time.Now, uptime: uptime, rules: map[string]*rule{}}
	if err := store.ReadJSON(m.file, &m.restarts); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the restarts by the watchdog are not known", "error", err)
	}
	return m
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower. Rules that did not change keep their state.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.c = c
	next := map[string]*rule{}
	for _, d := range model.WatchdogRules(c) {
		if model.Bool(d.Disabled) {
			continue
		}
		r := m.rules[d.Name]
		if r == nil || !same(r.def, d) {
			r = &rule{def: d, state: api.WatchdogRuleStatusStateWaiting, since: m.now()}
		}
		next[d.Name] = r
	}
	for name, r := range m.rules {
		if next[name] != r && r.cancel != nil {
			r.cancel()
		}
	}
	m.rules = next
	m.launch()
}

func same(a, b api.WatchdogRule) bool {
	a.Description = b.Description
	return reflect.DeepEqual(a, b)
}

// launch starts the rules that do not run yet. The caller holds mu.
func (m *Manager) launch() {
	if m.ctx == nil {
		return
	}
	for _, r := range m.rules {
		if r.cancel == nil {
			ctx, cancel := context.WithCancel(m.ctx)
			r.cancel = cancel
			go m.watch(ctx, r)
		}
	}
}

// Run follows the rules until ctx ends.
func (m *Manager) Run(ctx context.Context, do Do) {
	m.mu.Lock()
	m.ctx, m.do = ctx, do
	m.launch()
	m.mu.Unlock()
}

func (m *Manager) watch(ctx context.Context, r *rule) {
	every := 10 * time.Second
	if n := model.Int(r.def.IntervalSeconds); n > 0 {
		every = time.Duration(n) * time.Second
	}
	wait := time.Duration(rand.Int64N(int64(min(every, time.Second))))
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if !m.here(r.def) {
			m.elsewhere(r)
			wait = every
			continue
		}
		began := time.Now()
		tctx, cancel := context.WithTimeout(ctx, min(testFor, every))
		err := m.look(tctx, r.def)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if m.result(r, err) {
			m.repair(ctx, r)
		}
		wait = max(every-time.Since(began), 0)
	}
}

// here reports whether this member of a cluster has to follow a rule.
func (m *Manager) here(r api.WatchdogRule) bool {
	if r.Check == api.WatchdogRuleCheckContainer && !m.do.Here(model.Str(r.Container)) {
		return false
	}
	switch r.Action {
	case api.WatchdogRuleActionRestartInterface:
		return m.do.Active(model.Str(r.RestartInterface))
	case api.WatchdogRuleActionRestartContainer:
		return m.do.Here(model.WatchdogContainer(r))
	case api.WatchdogRuleActionRestartModule:
		return true // each member has its own
	}
	if r.Check == api.WatchdogRuleCheckContainer || r.Check == api.WatchdogRuleCheckModule {
		return true
	}
	return m.do.Active(model.Str(r.Interface))
}

// look tells why what a rule looks at does not work, or nil.
func (m *Manager) look(ctx context.Context, r api.WatchdogRule) error {
	if t, ok := model.WatchdogTest(r); ok {
		return m.do.Test(ctx, t)
	}
	switch r.Check {
	case api.WatchdogRuleCheckMonitor:
		down, tested, err := m.do.Monitor(model.Str(r.Monitor))
		switch {
		case !tested:
			return errUnknown
		case down:
			return cmp.Or(err, errors.New("the monitor is down"))
		}
		return nil
	case api.WatchdogRuleCheckModule:
		s, known := m.do.Module(string(*r.Module))
		return judge(s.State, s.Message, known)
	case api.WatchdogRuleCheckContainer:
		name := model.Str(r.Container)
		s, known := m.do.Container(name)
		if err := judge(s.State, s.Message, known); err != nil || r.Port == nil {
			return err
		}
		m.mu.Lock()
		address := ""
		for _, x := range model.Containers(m.c) {
			if x.Name == name {
				address = x.Address
			}
		}
		m.mu.Unlock()
		return answers(ctx, address, *r.Port, model.Str(r.Path))
	}
	return errUnknown
}

func judge(s api.ModuleState, message *string, known bool) error {
	switch {
	case known && s == api.ModuleStateFault:
		return errors.New(cmp.Or(model.Str(message), "it does not run"))
	case !known || s != api.ModuleStateRunning:
		return errUnknown // off, or it starts, which becomes a fault when it takes too long
	}
	return nil
}

func (m *Manager) elsewhere(r *rule) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r.state != api.WatchdogRuleStatusStateElsewhere {
		*r = rule{def: r.def, cancel: r.cancel, state: api.WatchdogRuleStatusStateElsewhere, since: m.now()}
	}
}

func (r *rule) become(s api.WatchdogRuleStatusState, now time.Time) {
	if r.state != s {
		r.state, r.since = s, now
	}
}

// result records one look, and tells whether to repair now.
func (m *Manager) result(r *rule, err error) bool {
	m.mu.Lock()
	now := m.now()
	if r.state == api.WatchdogRuleStatusStateElsewhere {
		r.become(api.WatchdogRuleStatusStateWaiting, now)
	}
	if errors.Is(err, errUnknown) {
		// What just started again gets its time. Failures before do not count on.
		r.streak = 0
		m.mu.Unlock()
		return false
	}
	r.err = err
	if err == nil {
		tell := r.state == api.WatchdogRuleStatusStateRepairing || r.state == api.WatchdogRuleStatusStateGaveUp
		first := r.state == api.WatchdogRuleStatusStateWaiting
		if r.good.IsZero() {
			r.good = now
		}
		r.streak = 0
		r.become(api.WatchdogRuleStatusStateGood, now)
		if now.Sub(r.good) >= steady {
			r.attempts, r.next = 0, time.Time{}
		}
		name, attempts, after := r.def.Name, r.attempts, model.List(r.def.Afterwards)
		m.mu.Unlock()
		text := fmt.Sprintf("Watchdog %s: it works again, after %s", name, times(attempts))
		if tell {
			m.publish("watchdog-good", name, text)
		}
		// It can also have come back while the firewall restarted.
		if len(after) > 0 && (tell || first && m.do.Switched(name)) {
			m.do.Actions(after, "watchdog-good", name, text)
		}
		return false
	}
	defer m.mu.Unlock()
	r.good = time.Time{}
	r.streak++
	if r.state == api.WatchdogRuleStatusStateGaveUp {
		return false
	}
	if r.streak < cmp.Or(model.Int(r.def.Failures), 3) {
		if r.state != api.WatchdogRuleStatusStateRepairing {
			r.become(api.WatchdogRuleStatusStateFailing, now)
		}
		return false
	}
	if !model.Holds(m.c, r.def.During, now) { // the repair waits for its time
		if r.state != api.WatchdogRuleStatusStateRepairing {
			r.become(api.WatchdogRuleStatusStateFailing, now)
		}
		return false
	}
	r.become(api.WatchdogRuleStatusStateRepairing, now)
	return !now.Before(r.next)
}

func times(n int) string {
	if n == 1 {
		return "1 attempt"
	}
	return fmt.Sprintf("%d attempts", n)
}

// repair does what the rule says once, or gives up.
func (m *Manager) repair(ctx context.Context, r *rule) {
	m.mu.Lock()
	d, why := r.def, r.err
	most := cmp.Or(model.Int(d.Attempts), 3)
	last := r.attempts >= most
	atLast := d.AtLast != nil && *d.AtLast == api.WatchdogRuleAtLastRestartFirewall
	m.mu.Unlock()

	if last && !atLast {
		m.giveUp(r, fmt.Sprintf("nothing more is done after %s", times(most)))
		return
	}
	action := d.Action
	if last {
		action = api.WatchdogRuleActionRestartFirewall
	}
	if action == api.WatchdogRuleActionRestartFirewall {
		m.restartFirewall(r, why)
		return
	}

	var what string
	var act func(context.Context) error
	switch action {
	case api.WatchdogRuleActionRestartInterface:
		n := model.Str(d.RestartInterface)
		what, act = "restart the interface "+n, func(ctx context.Context) error { return m.do.Interface(ctx, n) }
	case api.WatchdogRuleActionRestartContainer:
		n := model.WatchdogContainer(d)
		what, act = "restart the container "+n, func(ctx context.Context) error { return m.do.RestartPod(ctx, n) }
	case api.WatchdogRuleActionRestartModule:
		n := model.WatchdogModule(d)
		what, act = "restart the module "+n, func(ctx context.Context) error { return m.do.RestartModule(ctx, n) }
	case api.WatchdogRuleActionRunActions:
		what = "run " + strings.Join(model.List(d.Run), ", ")
	}
	m.mu.Lock()
	r.attempts++
	n := r.attempts
	pause := time.Duration(cmp.Or(model.Int(d.WaitSeconds), 60)) * time.Second
	for i := 1; i < n && pause < longest; i++ {
		pause *= 2
	}
	pause = min(pause, longest)
	m.mu.Unlock()
	text := fmt.Sprintf("Watchdog %s: %v. Attempt %d of %d: %s", d.Name, why, n, most, what)
	m.publish("watchdog-repair", d.Name, text)
	var err error
	if act == nil {
		m.do.Actions(model.List(d.Run), "watchdog-repair", d.Name, text)
	} else {
		actx, cancel := context.WithTimeout(ctx, actFor)
		err = act(actx)
		cancel()
	}
	if err != nil {
		slog.Error("the watchdog could not repair it", "rule", d.Name, "error", err)
	}
	m.mu.Lock()
	// The time counts from the end, because a restart can take a while itself.
	r.did, r.didAt, r.didErr, r.next, r.streak = what, m.now(), err, m.now().Add(pause), 0
	m.mu.Unlock()
}

func (m *Manager) giveUp(r *rule, text string) {
	m.mu.Lock()
	r.become(api.WatchdogRuleStatusStateGaveUp, m.now())
	name, why := r.def.Name, r.err
	m.mu.Unlock()
	m.publish("watchdog-gave-up", name, fmt.Sprintf("Watchdog %s: %v, and %s", name, why, text))
}

// recent counts the restarts in the last 24 hours. The caller holds mu.
func (m *Manager) recent() int {
	n := 0
	for _, t := range m.restarts {
		if a := m.now().Sub(t); a < 24*time.Hour {
			n++
		}
	}
	return n
}

// restartFirewall starts the machine again, unless it did so too often, or
// something else has to finish first.
func (m *Manager) restartFirewall(r *rule, why error) {
	hold := ""
	if left := settled - m.uptime(); left > 0 {
		hold = "the firewall started less than 10 minutes ago"
	} else {
		hold = m.do.Hold()
	}
	m.mu.Lock()
	most := 2
	if w := m.c.Watchdog; w != nil {
		most = cmp.Or(model.Int(w.RestartsPerDay), 2)
	}
	if m.recent() >= most {
		m.mu.Unlock()
		m.giveUp(r, fmt.Sprintf("the firewall already restarted %d times in 24 hours because of a rule, so it does not do so again", most))
		return
	}
	if hold == "" && m.restart {
		hold = "the firewall restarts already"
	}
	name := r.def.Name
	if hold != "" {
		r.next = m.now().Add(30 * time.Second)
		r.did, r.didAt, r.didErr = "wait with a restart of the firewall", m.now(), errors.New(hold)
		m.mu.Unlock()
		return
	}
	m.restart = true
	m.restarts = append(m.restarts, m.now())
	if n := len(m.restarts) - 50; n > 0 {
		m.restarts = m.restarts[n:]
	}
	r.did, r.didAt, r.didErr, r.next = "restart the firewall", m.now(), nil, m.now().Add(longest)
	// Without a note of this restart, nothing would stop the next ones.
	err := store.WriteJSON(m.file, m.restarts)
	m.mu.Unlock()
	if err == nil {
		m.publish("watchdog-restart", name, fmt.Sprintf("Watchdog %s: %v. The firewall restarts", name, why))
		time.Sleep(leave) // messages have to get out first
		err = m.do.Firewall()
	}
	if err != nil {
		slog.Error("the watchdog could not restart the firewall", "rule", name, "error", err)
		m.mu.Lock()
		m.restart, r.didErr = false, err
		m.mu.Unlock()
	}
}

// leave is the time that messages get before the firewall restarts.
var leave = 10 * time.Second

// due is when a rule repairs next, or zero when that is now or not known. The caller holds mu.
func (m *Manager) due(r *rule) time.Time {
	now := m.now()
	if r.state == api.WatchdogRuleStatusStateFailing || r.state == api.WatchdogRuleStatusStateRepairing {
		if at := later(now, r.next); model.Holds(m.c, r.def.During, at) {
			if at.After(now) {
				return at
			}
		} else if _, w := model.Around(m.c, *r.def.During, at); !w.From.IsZero() {
			return w.From
		}
	}
	return time.Time{}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Status tells what the rules see and did, and whether a hang is noticed.
func (m *Manager) Status() api.WatchdogStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, on := model.RestartsOnHang(m.c)
	out := api.WatchdogStatus{Hang: hangStatus(m.status, on), Restarts: m.recent(), Rules: []api.WatchdogRuleStatus{}}
	for _, d := range model.WatchdogRules(m.c) {
		r := m.rules[d.Name]
		if r == nil {
			continue
		}
		s := api.WatchdogRuleStatus{Name: d.Name, State: r.state, Attempts: r.attempts, Since: model.Ptr(r.since)}
		if r.err != nil {
			s.Error = model.Ptr(r.err.Error())
		}
		if next := m.due(r); !next.IsZero() {
			s.Next = &next
		}
		if r.did != "" {
			s.LastAction, s.LastActionAt = model.Ptr(r.did), model.Ptr(r.didAt)
			if r.didErr != nil {
				s.LastActionError = model.Ptr(r.didErr.Error())
			}
		}
		out.Rules = append(out.Rules, s)
	}
	return out
}
