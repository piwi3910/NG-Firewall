// Package telemetry sends what happens on the firewall to outside monitoring
// tools: log entries, measurements and flow records.
package telemetry

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// How much waits for a destination that is slow or away. What does not fit is
// counted as lost, because the firewall itself must never wait.
const (
	keepLogs  = 10_000
	keepFlows = 20_000
)

const timeout = 10 * time.Second

// Manager runs the destinations in the running configuration.
type Manager struct {
	// Version of the firewall, which some formats of the log name.
	Version string
	// Metrics measures the firewall.
	Metrics func(ctx context.Context) []Metric
	// Owner tells which policy allowed a connection, its interfaces and its app.
	Owner func(c Tuple) Owner
	// Report hears about connections while reporting is on.
	Report func(Flow)

	mu        sync.Mutex
	ctx       context.Context // nil until Run
	c         model.Config
	zones     map[string]string // by interface
	sinks     map[string]*sink
	stopFlows context.CancelFunc
}

// sink is one destination.
type sink struct {
	name  string
	kind  api.TelemetryStatusType
	def   any // the settings it was started with
	kinds []api.LogKind
	run   func(ctx context.Context, s *sink)

	cancel context.CancelFunc
	logs   chan Record
	flows  chan Flow

	mu         sync.Mutex
	sent, lost int64
	last       time.Time
	err        error
}

// New returns a manager that sends nothing until Run.
func New() *Manager { return &Manager{sinks: map[string]*sink{}} }

// Prepare has nothing to do.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running follows a new configuration. Destinations that did not change go on.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.c = c
	m.zones = map[string]string{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			m.zones[i] = z.Name
		}
	}
	next := map[string]*sink{}
	for key, s := range m.wanted(c) {
		if old := m.sinks[key]; old != nil && reflect.DeepEqual(old.def, s.def) {
			s = old
		}
		next[key] = s
	}
	for key, s := range m.sinks {
		if next[key] != s && s.cancel != nil {
			s.cancel()
		}
	}
	m.sinks = next
	m.launch()
}

func (m *Manager) wanted(c model.Config) map[string]*sink {
	out := map[string]*sink{}
	if c.Telemetry == nil {
		return out
	}
	host := c.System.Hostname
	from := origin{host, m.Version}
	for _, d := range model.List(c.Telemetry.LogServers) {
		if model.Bool(d.Disabled) {
			continue
		}
		out["log "+d.Name] = &sink{
			name: d.Name, kind: api.TelemetryStatusTypeLogServer, def: []any{from, d}, kinds: model.LogKinds(d),
			logs: make(chan Record, keepLogs),
			run:  func(ctx context.Context, s *sink) { syslog(ctx, s, d, from) },
		}
	}
	for _, d := range model.List(c.Telemetry.FlowCollectors) {
		if model.Bool(d.Disabled) {
			continue
		}
		out["flow "+d.Name] = &sink{
			name: d.Name, kind: api.TelemetryStatusTypeFlowCollector, def: d,
			flows: make(chan Flow, keepFlows),
			run:   func(ctx context.Context, s *sink) { ipfix(ctx, s, d) },
		}
	}
	if d := c.Telemetry.OpenTelemetry; d != nil && model.Bool(d.Enabled) {
		out["open-telemetry"] = &sink{
			name: "open-telemetry", kind: api.TelemetryStatusTypeOpenTelemetry, def: []any{host, *d}, kinds: model.List(d.Logs),
			logs: make(chan Record, keepLogs),
			run:  func(ctx context.Context, s *sink) { m.openTelemetry(ctx, s, *d, host) },
		}
	}
	return out
}

// launch starts what does not run yet, and follows connections only while
// somebody wants to know about them. The caller holds mu.
func (m *Manager) launch() {
	if m.ctx == nil {
		return
	}
	for _, s := range m.sinks {
		if s.cancel == nil {
			ctx, cancel := context.WithCancel(m.ctx)
			s.cancel = cancel
			go s.run(ctx, s)
		}
	}
	switch want := model.FollowsConnections(m.c); {
	case want && m.stopFlows == nil:
		ctx, cancel := context.WithCancel(m.ctx)
		m.stopFlows = cancel
		go followConnections(ctx, m.Owner, m.flow, m.missed)
	case !want && m.stopFlows != nil:
		m.stopFlows()
		m.stopFlows = nil
	}
}

// Run sends until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ctx = ctx
	m.launch()
}

// Status describes the destinations, sorted by type and name.
func (m *Manager) Status() []api.TelemetryStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.sinks))
	for k := range m.sinks {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := []api.TelemetryStatus{}
	for _, k := range keys {
		out = append(out, m.sinks[k].status())
	}
	return out
}

func (s *sink) status() api.TelemetryStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := api.TelemetryStatus{Name: s.name, Type: s.kind, State: api.TelemetryStatusStateWaiting, Sent: s.sent, Lost: s.lost}
	if !s.last.IsZero() {
		st.LastSent = model.Ptr(s.last)
		st.State = api.TelemetryStatusStateWorking
	}
	if s.err != nil {
		st.State, st.Error = api.TelemetryStatusStateFault, model.Ptr(s.err.Error())
	}
	return st
}

func (s *sink) ok(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent += int64(n)
	s.last, s.err = time.Now(), nil
}

func (s *sink) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func (s *sink) drop(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lost += int64(n)
}

// log hands r to every destination that wants its kind.
func (m *Manager) log(r Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sinks {
		if slices.Contains(s.kinds, r.Kind) {
			select {
			case s.logs <- r:
			default:
				s.drop(1)
			}
		}
	}
}

func (m *Manager) wants(k api.LogKind) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sinks {
		if slices.Contains(s.kinds, k) {
			return true
		}
	}
	return false
}

// zoned adds the zones of the interfaces in r, which security products ask for.
func (m *Manager) zoned(r *Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.add("in_zone", m.zones[r.get("in")])
	r.add("out_zone", m.zones[r.get("out")])
}

func (m *Manager) flow(f Flow) {
	m.mu.Lock()
	reports := m.Report != nil && model.Reports(m.c)
	for _, s := range m.sinks {
		if s.flows != nil {
			select {
			case s.flows <- f:
			default:
				s.drop(1)
			}
		}
	}
	m.mu.Unlock()
	if reports {
		m.Report(f)
	}
	if f.Ended && m.wants(api.LogKindConnection) {
		r := connectionRecord(f)
		m.zoned(&r)
		m.log(r)
	}
}

// missed notes that the kernel had more to tell about connections than we
// could read, or that it tells nothing.
func (m *Manager) missed(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sinks {
		if s.flows != nil || slices.Contains(s.kinds, api.LogKindConnection) {
			s.fail(err)
		}
	}
}

// pause waits longer after each failure. It returns false when ctx ends.
func pause(ctx context.Context, failures int) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(min(time.Second<<min(failures, 5), 30*time.Second)):
		return true
	}
}

// tlsConfig trusts certificate, or the public authorities without one.
func tlsConfig(certificate *string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if s := model.Str(certificate); s != "" {
		b64, err := model.Certificate(s)
		if err != nil {
			return nil, err
		}
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		c.RootCAs = x509.NewCertPool()
		c.RootCAs.AddCert(cert)
	}
	return c, nil
}

// plain removes the address from an error, because it can hold a key.
func plain(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}
