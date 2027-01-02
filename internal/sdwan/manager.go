// Package sdwan measures the internet lines and the tunnels between sites, and
// sends traffic over the ones that suit it.
package sdwan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/system"
)

const (
	usualInterval = 500 * time.Millisecond
	usualFailures = 5
	answerTime    = time.Second     // the least time a packet has to come back
	lookAgain     = 5 * time.Second // time between looks at the routes in force
)

// aim is one address to measure a target with.
type aim struct {
	target
	exit exit
	to   netip.Addr
}

type running struct {
	*probe
	token uint64
}

// Manager keeps the choice of lines up to date. It is a Follower of the engine.
type Manager struct {
	active bool // whether we may change routes and rules of this machine
	// Accelerated lists the sites that take accelerated connections now, and
	// Moved is called when connections have to take other lines.
	Accelerated func() []string
	Moved       func(context.Context)
	// Leads tells whether this member of a cluster serves the lines.
	Leads func() bool
	wake  chan struct{}
	ping  *pinger

	mu        sync.Mutex
	c         model.Config
	version   int // counts the configurations
	probes    map[aim]running
	tokens    map[uint64]aim
	memory    memory
	decided   decision
	siteUp    map[string]bool
	lineUp    map[string]bool
	dirty     bool      // the rules in force may not be the ones we want
	reloaded  time.Time // when the engine last asked for the rules
	routesOld bool
	looked    time.Time
	script    string
	fault     string    // what has gone wrong for a while
	faulty    time.Time // since when something goes wrong
}

// New returns a manager that does nothing until Run.
func New(active bool) *Manager {
	return &Manager{active: active, Leads: func() bool { return true }, wake: make(chan struct{}, 1), ping: newPinger(), probes: map[aim]running{}, tokens: map[uint64]aim{},
		memory: newMemory(), siteUp: map[string]bool{}, lineUp: map[string]bool{}, routesOld: true}
}

// Prepare has nothing to do.
func (m *Manager) Prepare(model.Config) error { return nil }

func used(c model.Config) bool {
	return len(model.SdwanLines(c)) > 0
}

// Local is part of engine.Local.
func (m *Manager) Local() {}

// Running follows a new configuration. What was measured is kept where the
// line or tunnel is still the same.
func (m *Manager) Running(c model.Config) {
	if c.Sdwan != nil && !m.Leads() {
		// The other member of the cluster has the lines, so there is nothing
		// to measure or choose here.
		s := *c.Sdwan
		s.Lines, c.Sdwan = nil, &s
	}
	m.mu.Lock()
	m.c = c
	m.version++
	next := map[aim]running{}
	exits := map[exit]bool{}
	for _, a := range aims(c) {
		r, ok := m.probes[a]
		if !ok {
			r = running{newProbe(), rand.Uint64()}
		}
		next[a] = r
		exits[a.exit] = true
	}
	m.probes, m.tokens = next, map[uint64]aim{}
	for a, r := range next {
		m.tokens[r.token] = a
	}
	m.dirty, m.routesOld = true, true
	m.mu.Unlock()
	m.ping.keep(exits)
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func aims(c model.Config) []aim {
	var out []aim
	for _, l := range model.SdwanLines(c) {
		for _, t := range model.List(l.Targets) {
			if a, err := netip.ParseAddr(t); err == nil {
				out = append(out, aim{target{line: l.Name}, exit{l.Interface, render.LineMark(c, l), a.Is6()}, a})
			}
		}
	}
	for _, l := range model.Overlay(c) {
		for _, p := range l.Peers {
			out = append(out, aim{target{l.Line.Name, l.Name, p.Site.Name}, exit{l.Name, render.TunnelMark(c, l.Name), true}, p.Address})
		}
	}
	return out
}

func (m *Manager) measures() map[target]Measure {
	all := map[target][]Measure{}
	for a, r := range m.probes {
		all[a.target] = append(all[a.target], r.measure())
	}
	out := map[target]Measure{}
	for t, ms := range all {
		out[t] = best(ms)
	}
	return out
}

func (m *Manager) chooser(c model.Config, mem memory) *chooser {
	qs := map[string]api.SdwanQuality{}
	for _, q := range model.List(model.Sdwan(c).Qualities) {
		qs[q.Name] = q
	}
	return &chooser{now: time.Now(), measures: m.measures(), qualities: qs, memory: mem}
}

func (m *Manager) choose(c model.Config, mem memory) decision {
	d := m.chooser(c, mem).decide(c)
	if m.Accelerated != nil {
		d.steering.Accelerated = m.Accelerated()
	}
	return d
}

// Steering tells which lines the rules for c should use now.
func (m *Manager) Steering(c model.Config) render.Steering {
	if !used(c) {
		return render.Steering{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reloaded = time.Now()
	// c may never come into force, so it must not change what we remember.
	mem := memory{map[target]map[string]time.Time{}, maps.Clone(m.memory.last)}
	for t, g := range m.memory.goodSince {
		mem.goodSince[t] = maps.Clone(g)
	}
	return m.choose(c, mem).steering
}

// Run measures and chooses until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	for {
		m.mu.Lock()
		on := used(m.c)
		every := usualInterval
		if n := model.Int(model.Sdwan(m.c).IntervalMs); n > 0 {
			every = time.Duration(n) * time.Millisecond
		}
		clean := !m.routesOld
		m.mu.Unlock()
		var tick <-chan time.Time
		if on || !clean {
			tick = time.After(every)
		}
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				return
			case a := <-m.ping.answers:
				m.answer(a)
			case <-m.wake:
				waiting = false
			case <-tick:
				waiting = false
			}
		}
		m.send()
		m.step(ctx)
	}
}

func (m *Manager) failures() int {
	if n := model.Int(model.Sdwan(m.c).Failures); n > 0 {
		return n
	}
	return usualFailures
}

func (m *Manager) answer(a answer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	aim, ok := m.tokens[a.token]
	if !ok {
		return
	}
	r := m.probes[aim]
	if sent, ok := r.sent[a.seq]; ok {
		delete(r.sent, a.seq)
		r.result(a.at.Sub(sent), a.at, m.failures())
	}
}

// send measures everything once.
func (m *Manager) send() {
	type packet struct {
		aim   aim
		token uint64
		seq   uint32
	}
	var ps []packet
	m.mu.Lock()
	for a, r := range m.probes {
		r.next++
		r.sent[r.next] = time.Now()
		ps = append(ps, packet{a, r.token, r.next})
	}
	m.mu.Unlock()
	for _, p := range ps {
		// One that cannot be sent has no answer either, and counts as lost.
		if err := m.ping.send(p.aim.exit, p.aim.to, p.token, p.seq); err != nil {
			slog.Debug("cannot measure", "line", p.aim.line, "error", err)
		}
	}
}

// step draws the conclusions from the measurements and puts them in force.
func (m *Manager) step(ctx context.Context) {
	m.mu.Lock()
	c, version, now := m.c, m.version, time.Now()
	for _, r := range m.probes {
		r.expire(now, answerTime, m.failures())
	}
	if m.memory.last == nil {
		m.memory = newMemory()
	}
	d := m.choose(c, m.memory)
	m.decided = d
	ended := m.tell(c)
	script := ""
	if used(c) {
		script = render.SteerScript(c, d.steering)
	}
	// The engine may have loaded rules with an older choice in the meantime.
	if !m.reloaded.IsZero() && now.Sub(m.reloaded) > lookAgain {
		m.dirty, m.reloaded = true, time.Time{}
	}
	load := m.dirty || script != m.script
	routes := load || m.routesOld || now.Sub(m.looked) > lookAgain
	m.mu.Unlock()
	if !m.active {
		m.mu.Lock()
		if m.version == version {
			m.dirty, m.routesOld = false, false
		}
		m.mu.Unlock()
		return
	}

	limit, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var errs []error
	if load && script != "" {
		errs = append(errs, system.Nft(limit, script))
	}
	var rerr error
	if routes {
		rerr = syncRoutes(limit, c, d)
		if load {
			// Connections on the fast path only look for their way again
			// after this.
			_, _ = ip(limit, "", "route", "flush", "cache")
		}
		errs = append(errs, rerr)
	}
	if load && m.Moved != nil {
		m.Moved(limit)
	}
	for _, l := range ended {
		endConnections(limit, c, l)
	}

	err := errors.Join(errs...)
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case err == nil || ctx.Err() != nil:
		m.fault, m.faulty = "", time.Time{}
	case m.faulty.IsZero():
		// Right after a commit the interfaces and rules may not be there yet.
		m.faulty = now
	case now.Sub(m.faulty) > lookAgain:
		if m.fault != err.Error() {
			slog.Warn("the choice of lines is not fully in force", "error", err)
		}
		m.fault = err.Error()
	}
	if m.version != version {
		return // a new configuration came meanwhile, and needs all of this
	}
	if load {
		m.dirty = errs != nil && errs[0] != nil && script != ""
		m.script = script
	}
	if routes {
		m.looked, m.routesOld = now, rerr != nil
	}
}

// tell publishes lines and sites that went down or came back. It returns the
// lines that went down while another one works. The caller holds mu.
func (m *Manager) tell(c model.Config) []api.SdwanLine {
	ms := m.measures()
	var ended []api.SdwanLine
	lines, sites := map[string]bool{}, map[string]bool{}
	other := false
	for _, l := range model.SdwanLines(c) {
		x, ok := ms[target{line: l.Name}]
		if ok && x.State == api.SdwanMeasureStateWaiting {
			continue
		}
		up := !ok || x.usable()
		lines[l.Name], other = up, other || up
		before, known := m.lineUp[l.Name]
		switch {
		case !up && (!known || before):
			events.Publish("sdwan-line-down", l.Name, fmt.Sprintf("Line %s is down: no answer from any of its targets", l.Name))
			ended = append(ended, l)
		case up && known && !before:
			events.Publish("sdwan-line-up", l.Name, fmt.Sprintf("Line %s is up again", l.Name))
		}
	}
	for _, w := range model.OtherSites(c) {
		tested, up := false, false
		for _, t := range w.Direct {
			x := ms[target{t.Line, t.Interface, t.Peer}]
			tested = tested || x.State != api.SdwanMeasureStateWaiting
			up = up || x.State == api.SdwanMeasureStateUp
		}
		if !tested {
			continue
		}
		sites[w.Site] = up
		before, known := m.siteUp[w.Site]
		if !up && (!known || before) {
			events.Publish("sdwan-site-down", w.Site, fmt.Sprintf("No tunnel to site %s works", w.Site))
		} else if up && known && !before {
			events.Publish("sdwan-site-up", w.Site, fmt.Sprintf("Site %s can be reached again", w.Site))
		}
	}
	m.lineUp, m.siteUp = lines, sites
	if !other {
		return nil
	}
	return ended
}

// Status describes the lines, the tunnels and what is in use.
func (m *Manager) Status() api.SdwanStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := api.SdwanStatus{Lines: []api.SdwanLineStatus{}, Tunnels: []api.SdwanTunnelStatus{}, Choices: []api.SdwanChoice{}}
	if k := model.WireguardPublic(model.Str(model.Sdwan(m.c).PrivateKey)); k != "" {
		out.PublicKey = &k
	}
	if s := model.Sdwan(m.c); m.fault != "" {
		out.Error = model.Ptr(m.fault)
	} else if name := model.Str(s.Name); name != "" {
		// Not a mistake in the configuration: the list may come later, from the
		// central server.
		if _, ok := model.OwnSite(m.c); !ok {
			out.Error = model.Ptr("There is no site " + name + " in the list of sites, so this firewall has no tunnels to the others")
		}
	}
	ms := m.measures()
	for _, l := range model.SdwanLines(m.c) {
		x, ok := ms[target{line: l.Name}]
		if !ok {
			x.State = api.SdwanMeasureStateUnmeasured
		}
		out.Lines = append(out.Lines, api.SdwanLineStatus{Name: l.Name, Interface: l.Interface, Measure: x.status()})
	}
	for _, w := range model.OtherSites(m.c) {
		for _, t := range w.Direct {
			out.Tunnels = append(out.Tunnels, api.SdwanTunnelStatus{Site: w.Site, Line: t.Line, RemoteLine: t.Remote, Interface: t.Interface,
				Measure: ms[target{t.Line, t.Interface, t.Peer}].status()})
		}
	}
	if used(m.c) {
		out.Choices = append(out.Choices, m.decided.report...)
	}
	return out
}

func (x Measure) status() api.SdwanMeasure {
	out := api.SdwanMeasure{State: x.State}
	if !x.Since.IsZero() {
		out.Since = &x.Since
	}
	if x.State == api.SdwanMeasureStateUp {
		out.LatencyMs, out.JitterMs = &x.Latency, &x.Jitter
	}
	if x.Results > 0 {
		out.LossPercent = &x.Loss
	}
	return out
}
