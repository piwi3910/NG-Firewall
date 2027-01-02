package accelerate

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const askEvery = time.Second

// Manager is the part of the acceleration in kvguardd. It knows which sites can
// take part.
type Manager struct {
	// Leads tells whether this member of a cluster has the lines.
	Leads  func() bool
	client *http.Client
	wake   chan struct{}

	mu      sync.Mutex
	active  bool
	reserve bool     // the other member of the cluster does it
	sites   []string // that have a tunnel to this one
	last    Status
	at      time.Time // of last
}

// NewManager finds the proxy at socket.
func NewManager(socket string) *Manager {
	return &Manager{Leads: func() bool { return true }, wake: make(chan struct{}, 1), client: &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		},
	}}}
}

// Prepare has nothing to do.
func (m *Manager) Prepare(model.Config) error { return nil }

// Local is part of engine.Local.
func (m *Manager) Local() {}

// Running takes over a configuration that came into force.
func (m *Manager) Running(c model.Config) {
	on, leads := model.Accelerates(c), m.Leads()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active, m.reserve, m.sites = on && leads, on && !leads, nil
	for _, l := range model.Overlay(c) {
		for _, p := range l.Peers {
			if !slices.Contains(m.sites, p.Site.Name) {
				m.sites = append(m.sites, p.Site.Name)
			}
		}
	}
	slices.Sort(m.sites)
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Run asks the proxy how it is doing until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	for ctx.Err() == nil {
		m.mu.Lock()
		on := m.active
		m.mu.Unlock()
		var tick <-chan time.Time
		if on {
			var s Status
			if err := m.ask(ctx, http.MethodGet, "/status", &s); err == nil {
				m.mu.Lock()
				m.last, m.at = s, time.Now()
				m.mu.Unlock()
			} else {
				m.mu.Lock()
				m.at = time.Time{} // it is gone, so nothing may go there
				m.mu.Unlock()
			}
			tick = time.After(askEvery)
		}
		select {
		case <-ctx.Done():
		case <-m.wake:
		case <-tick:
		}
	}
}

func (m *Manager) ask(ctx context.Context, method, path string, into any) error {
	r, err := http.NewRequestWithContext(ctx, method, "http://proxy"+path, nil)
	if err != nil {
		return err
	}
	a, err := m.client.Do(r)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	if a.StatusCode != http.StatusOK {
		return fmt.Errorf("the proxy answered %s", a.Status)
	}
	if into == nil {
		return nil
	}
	return json.NewDecoder(a.Body).Decode(into)
}

func (m *Manager) running() bool { return m.active && time.Since(m.at) < 3*askEvery }

// Ready lists the sites to which connections can be accelerated now.
func (m *Manager) Ready() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running() || m.last.Busy {
		return nil
	}
	return m.last.Ready
}

// Moved tells the proxy that the choice of lines changed.
func (m *Manager) Moved(ctx context.Context) {
	m.mu.Lock()
	on := m.running()
	m.mu.Unlock()
	if on {
		_ = m.ask(ctx, http.MethodPost, "/moved", nil)
	}
}

// Status describes the proxy and the sites it can work with.
func (m *Manager) Status() api.AccelerationStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := api.AccelerationStatus{Enabled: m.active, Running: m.running(), Sites: []api.AccelerationSite{}}
	if m.reserve {
		out.Enabled, out.Reserve = true, model.Ptr(true)
		return out
	}
	if !m.active {
		return out
	}
	for _, s := range m.sites {
		out.Sites = append(out.Sites, api.AccelerationSite{Name: s, Ready: out.Running && slices.Contains(m.last.Ready, s)})
	}
	if out.Running {
		s := m.last
		out.Connections, out.Total = s.Open, s.Total
		out.Sent = api.AccelerationTraffic{Bytes: s.Sent, OnLine: s.SentLine}
		out.Received = api.AccelerationTraffic{Bytes: s.Received, OnLine: s.ReceivedLine}
	}
	return out
}
