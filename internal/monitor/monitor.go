// Package monitor tests hosts and services, and runs actions when a result
// changes or at set times.
package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// testTimeout is the longest a test may take. Tests with a shorter interval
// get that instead.
const testTimeout = 5 * time.Second

type state struct {
	def     api.Monitor
	cancel  context.CancelFunc
	down    bool
	streak  int // results in a row that disagree with down
	tested  time.Time
	since   time.Time
	latency time.Duration
	err     error
}

// Manager runs the monitors and schedules of the running configuration.
type Manager struct {
	services bool // whether we may touch interfaces of this machine
	// Active reports whether this firewall does the work for an interface, or
	// what only one of the members of a cluster may do.
	Active func(iface string) bool

	mu     sync.Mutex
	ctx    context.Context // nil until Run
	c      model.Config
	states map[string]*state

	objects *objects.Manager
	routes  func()
	client  *http.Client
	test    func(ctx context.Context, m api.Monitor) error

	// Change is for actions that turn something on or off, and File remembers what they
	// did. Load reads it.
	Change   Change
	File     string
	again    time.Duration // until the next try while a commit waits for confirmation
	entered  model.Config  // the configuration as people see it
	queue    []turning
	switched []Switched

	// Tell hears of each monitor that goes down or comes back, also without actions.
	// One that is changed or deleted while it is down comes back.
	Tell func(kind, name, text string)

	// Power fails while the power is out.
	Power func() error
	// Redial connects a mobile connection again.
	Redial func(name string)
	// Device takes an action for a linked device, and returns at once.
	Device func(by string, a api.Action)
}

// New returns a manager that does nothing until Run.
func New(services bool) *Manager {
	return &Manager{
		services: services,
		again:    15 * time.Second,
		states:   map[string]*state{},
		client:   &http.Client{Timeout: 30 * time.Second},
		test:     test,
		Active:   func(string) bool { return true },
		Power:    func() error { return nil },
		Redial:   func(string) {},
	}
}

// Load reads what actions turned on or off before.
func (m *Manager) Load(file string) {
	m.File = file
	if err := store.ReadJSON(file, &m.switched); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("what actions turned on or off is not known", "error", err)
	}
}

// Prepare has nothing to do.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running follows a new configuration. Monitors that did not change keep
// their state.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.c = c
	next := map[string]*state{}
	for _, d := range model.List(c.Monitors) {
		if model.Bool(d.Disabled) {
			continue
		}
		s := m.states[d.Name]
		if s == nil || !sameTest(s.def, d) {
			s = &state{}
		}
		s.def = d
		next[d.Name] = s
	}
	forgot := false
	for name, s := range m.states {
		if next[name] != s {
			forgot = forgot || s.down
			if s.down && m.Tell != nil {
				go m.Tell("monitor-up", name, "Monitor "+name+" is no longer there, or tests something else")
			}
			if s.cancel != nil {
				s.cancel()
			}
		}
	}
	m.states = next
	m.launch()
	// The routes of c were made while such a monitor still counted as down. The
	// caller holds a lock that routes needs.
	if forgot && m.routes != nil {
		go m.routes()
	}
}

// sameTest tells whether only the actions or texts of a monitor changed.
func sameTest(a, b api.Monitor) bool {
	a.OnDown, a.OnUp, a.Description = b.OnDown, b.OnUp, b.Description
	return reflect.DeepEqual(a, b)
}

// launch starts the monitors that do not run yet. The caller holds mu.
func (m *Manager) launch() {
	if m.ctx == nil {
		return
	}
	for name, s := range m.states {
		if s.cancel == nil {
			ctx, cancel := context.WithCancel(m.ctx)
			s.cancel = cancel
			go m.watch(ctx, name, s)
		}
	}
}

// Run tests and acts until ctx ends. routes is called when a monitor that a
// route depends on changes.
func (m *Manager) Run(ctx context.Context, objs *objects.Manager, routes func()) {
	m.mu.Lock()
	m.ctx, m.objects, m.routes = ctx, objs, routes
	m.launch()
	m.mu.Unlock()
	for {
		now := time.Now()
		next := now.Truncate(time.Minute).Add(time.Minute)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		m.mu.Lock()
		c := m.c
		m.mu.Unlock()
		for _, s := range model.List(c.Schedules) {
			if due(c, s, next.In(model.Location(c))) && m.Active("") {
				m.act(s.Actions, "schedule", s.Name, "Schedule "+s.Name+" ran")
			}
		}
	}
}

// due tells whether s runs in the minute that starts at t.
func due(c model.Config, s api.Schedule, t time.Time) bool {
	return !model.Bool(s.Disabled) && model.Due(c, s.Days, s.Time, s.During, model.Int(s.EveryMinutes), t)
}

// Down tells whether a monitor found its target unreachable. Unknown and
// untested monitors are up.
func (m *Manager) Down(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.states[name]
	return s != nil && s.down
}

// Status describes the monitors in the order of the configuration.
func (m *Manager) Status() []api.MonitorStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.MonitorStatus{}
	for _, d := range model.List(m.c.Monitors) {
		s := m.states[d.Name]
		if s == nil {
			continue
		}
		st := api.MonitorStatus{Name: d.Name, Up: !s.down, Tested: !s.tested.IsZero()}
		if st.Tested {
			st.LastTest, st.Since = model.Ptr(s.tested), model.Ptr(s.since)
			if s.err != nil {
				st.Error = model.Ptr(s.err.Error())
			} else {
				st.Milliseconds = model.Ptr(float64(s.latency.Microseconds()) / 1000)
			}
		}
		out = append(out, st)
	}
	return out
}

func (m *Manager) watch(ctx context.Context, name string, s *state) {
	m.mu.Lock()
	def := s.def // only its actions and texts can change meanwhile
	m.mu.Unlock()
	every := 10 * time.Second
	if n := model.Int(def.IntervalSeconds); n > 0 {
		every = time.Duration(n) * time.Second
	}
	// Spread the first tests, so many monitors do not work in step.
	wait := time.Duration(rand.Int64N(int64(min(every, time.Second))))
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if !m.Active(model.Str(def.Interface)) {
			wait = min(every, time.Second) // the other member tells the result
			continue
		}
		began := time.Now()
		tctx, cancel := context.WithTimeout(ctx, min(testTimeout, every))
		var err error
		if def.Type == api.MonitorTypeUps {
			err = m.Power()
		} else {
			err = m.test(tctx, def)
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		m.result(name, s, time.Since(began), err)
		wait = max(every-time.Since(began), 0)
	}
}

// result records one test and acts when the state changes.
func (m *Manager) result(name string, s *state, took time.Duration, err error) {
	m.mu.Lock()
	if m.states[name] != s {
		m.mu.Unlock()
		return
	}
	now := time.Now()
	first := s.tested.IsZero()
	if first {
		s.since = now
	}
	s.tested, s.latency, s.err = now, took, err
	if (err != nil) == s.down {
		s.streak = 0
		var late []string // it came back while nobody looked
		if first && err == nil && m.switchedBy(by("monitor", name)) {
			late = model.List(s.def.OnUp)
		}
		m.mu.Unlock()
		m.act(late, "monitor-up", name, "Monitor "+name+" is up again")
		return
	}
	s.streak++
	need := 3
	if n := model.Int(s.def.Failures); n > 0 {
		need = n
	}
	if s.streak < need {
		m.mu.Unlock()
		return
	}
	s.down, s.streak, s.since = !s.down, 0, now
	kind, text, actions := "monitor-up", "Monitor "+name+" is up again", model.List(s.def.OnUp)
	if s.down {
		kind, text, actions = "monitor-down", fmt.Sprintf("Monitor %s is down: %v", name, err), model.List(s.def.OnDown)
	}
	switches := m.switches(name)
	routes := m.routes
	m.mu.Unlock()
	slog.Info("monitor changed", "monitor", name, "down", kind == "monitor-down")
	if switches {
		routes()
	}
	if m.Tell != nil {
		m.Tell(kind, name, text)
	}
	m.act(actions, kind, name, text)
}

// switches reports whether routes depend on a monitor. The caller holds mu.
func (m *Manager) switches(name string) bool {
	return slices.ContainsFunc(model.RoutingTables(m.c), func(t model.RoutingIn) bool {
		return slices.ContainsFunc(t.Routes, func(r api.Route) bool { return model.Str(r.Monitor) == name })
	})
}

// Results tells which monitors are down, of those that are tested here.
func (m *Manager) Results() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]bool{}
	for name, s := range m.states {
		if !s.tested.IsZero() && m.Active(model.Str(s.def.Interface)) {
			out[name] = s.down
		}
	}
	return out
}

var errElsewhere = errors.New("the other member of the cluster gets no answer")

// Adopt takes the results of the other member of a cluster for the monitors
// that are not tested here. That member also runs the actions.
func (m *Manager) Adopt(down map[string]bool) {
	m.mu.Lock()
	changed := false
	for name, d := range down {
		s := m.states[name]
		if s == nil || m.Active(model.Str(s.def.Interface)) {
			continue
		}
		s.tested, s.err = time.Now(), nil
		if d {
			s.err = errElsewhere
		}
		if s.since.IsZero() || s.down != d {
			changed = changed || s.down != d && m.switches(name)
			s.down, s.since, s.streak = d, s.tested, 0
		}
	}
	routes := m.routes
	m.mu.Unlock()
	if changed && routes != nil {
		routes()
	}
}

// act runs actions one after another, without making the caller wait.
func (m *Manager) act(names []string, kind, name, text string) {
	if len(names) == 0 {
		return
	}
	m.mu.Lock()
	byName := map[string]api.Action{}
	for _, a := range model.List(m.c.Actions) {
		byName[a.Name] = a
	}
	host, ctx := m.c.System.Hostname, m.ctx
	m.mu.Unlock()
	t := turning{by: by(kind, name)}
	for _, n := range names {
		if model.Switches(byName[n]) {
			t.actions = append(t.actions, byName[n])
		}
	}
	if len(t.actions) > 0 {
		m.turn(t)
	}
	go func() {
		for _, n := range names {
			if model.Switches(byName[n]) {
				continue
			}
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := m.do(ctx, byName[n], host, kind, name, text)
			cancel()
			if err != nil {
				slog.Error("action failed", "action", n, "because", name, "error", err)
			}
		}
	}()
}

func (m *Manager) do(ctx context.Context, a api.Action, host, kind, name, text string) error {
	if extra := model.Str(a.Text); extra != "" {
		text += ". " + extra
	}
	switch a.Type {
	case api.ActionTypeAlert:
		events.Publish(kind, name, text)
	case api.ActionTypeWebhook:
		// "text" is the field that common chat services show.
		body, err := json.Marshal(map[string]string{"text": host + ": " + text, "firewall": host, "kind": kind, "name": name, "time": time.Now().Format(time.RFC3339)})
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, model.Str(a.Url), bytes.NewReader(body))
		if err != nil {
			return errors.New("the address is not valid") // err would show the secret address
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := m.client.Do(req)
		if err != nil {
			var u *url.Error
			if errors.As(err, &u) {
				err = u.Err // u itself would show the secret address
			}
			return fmt.Errorf("calling failed: %w", err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("the service answered %s", resp.Status)
		}
	case api.ActionTypeReconnect:
		return m.Reconnect(ctx, model.Str(a.Interface))
	case api.ActionTypeAddAddress:
		return m.objects.Update(model.Str(a.Object), []string{model.Str(a.Address)}, nil, 0)
	case api.ActionTypeRemoveAddress:
		return m.objects.Update(model.Str(a.Object), nil, []string{model.Str(a.Address)}, 0)
	case api.ActionTypeDeviceInterfaceOn, api.ActionTypeDeviceInterfaceOff, api.ActionTypeDeviceReboot:
		if m.Device == nil {
			return errors.New("this firewall cannot reach linked devices now")
		}
		m.Device(by(kind, name), a)
	}
	return nil
}

// Reconnect asks for a new connection on an interface that dials or gets its address
// from a provider.
func (m *Manager) Reconnect(ctx context.Context, i string) error {
	m.mu.Lock()
	is := func(t api.InterfaceType) bool {
		return slices.ContainsFunc(m.c.Interfaces, func(x api.Interface) bool { return x.Name == i && x.Type == t })
	}
	dial, pppoe := is(api.InterfaceTypeMobile), is(api.InterfaceTypePppoe)
	m.mu.Unlock()
	if dial {
		m.Redial(i)
		return nil
	}
	if !m.services {
		return nil
	}
	if !m.Active(i) {
		return fmt.Errorf("the other member of the cluster has %s", i)
	}
	args := []string{"networkctl", "renew", i}
	if pppoe {
		args = []string{"systemctl", "restart", "kvguard-pppoe@" + i + ".service"}
	}
	if out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// Result tells whether a monitor is down. Its error is why the last test failed,
// and tested is false until the first result.
func (m *Manager) Result(name string) (down, tested bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.states[name]
	if s == nil {
		return false, false, nil
	}
	return s.down, !s.tested.IsZero(), s.err
}

// Act runs actions of the configuration for something else than a monitor. The
// caller does not wait for them.
func (m *Manager) Act(names []string, kind, name, text string) { m.act(names, kind, name, text) }

// Test tries a target once, as a monitor does.
func Test(ctx context.Context, d api.Monitor) error { return test(ctx, d) }

// test tries one monitor. It returns nil when the target works.
func test(ctx context.Context, m api.Monitor) error {
	dev := model.Str(m.Interface)
	dialer := &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		if dev == "" {
			return nil
		}
		var err error
		if cerr := c.Control(func(fd uintptr) { err = syscall.BindToDevice(int(fd), dev) }); cerr != nil {
			return cerr
		}
		return os.NewSyscallError("bind to interface", err)
	}}
	switch m.Type {
	case api.MonitorTypePing:
		args := []string{"-n", "-q", "-c", "1"}
		if t, ok := ctx.Deadline(); ok {
			args = append(args, "-W", strconv.Itoa(max(int(time.Until(t).Seconds()), 1)))
		}
		if dev != "" {
			args = append(args, "-I", dev)
		}
		if err := exec.CommandContext(ctx, "ping", append(args, "--", m.Target)...).Run(); err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return err
			}
			return errors.New("no answer")
		}
		return nil
	case api.MonitorTypeTcp:
		c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(m.Target, strconv.Itoa(model.Int(m.Port))))
		if err != nil {
			return errors.New("cannot connect")
		}
		return c.Close()
	case api.MonitorTypeHttp:
		tr := &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.Target, nil)
		if err != nil {
			return err
		}
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			return errors.Unwrap(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			return fmt.Errorf("the server answered %s", resp.Status)
		}
		return nil
	case api.MonitorTypeDns:
		if _, err := net.DefaultResolver.LookupNetIP(ctx, "ip", m.Target); err != nil {
			return errors.New("the name cannot be looked up")
		}
		return nil
	}
	return fmt.Errorf("unknown test %q", m.Type)
}
