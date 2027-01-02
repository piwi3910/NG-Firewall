package webfirewall

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Manager is the part of the web application firewall in kvguardd. It collects
// the reports of the program that inspects.
type Manager struct {
	client *http.Client

	mu     sync.Mutex
	active bool
	wake   chan struct{}
}

// NewManager finds the program at socket.
func NewManager(socket string) *Manager {
	return &Manager{wake: make(chan struct{}, 1), client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		},
	}}}
}

// Prepare has nothing to do before a commit.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running takes over a configuration that came into force.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.active = len(model.Protected(c)) > 0
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) isActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

func (m *Manager) ask(ctx context.Context, path string) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://webfirewall"+path, nil)
	if err != nil {
		return nil, err
	}
	return m.client.Do(r)
}

// Run gives the reports to take until ctx ends.
func (m *Manager) Run(ctx context.Context, take func(Report)) {
	for ctx.Err() == nil {
		if !m.isActive() {
			select {
			case <-ctx.Done():
			case <-m.wake:
			}
			continue
		}
		if r, err := m.ask(ctx, "/reports"); err == nil {
			in := json.NewDecoder(r.Body)
			for {
				var x Report
				if in.Decode(&x) != nil {
					break
				}
				take(x)
			}
			_ = r.Body.Close()
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// Status asks the program what it did.
func (m *Manager) Status(ctx context.Context) api.WebFirewallStatus {
	out := api.WebFirewallStatus{Services: []api.WebFirewallServiceStatus{}}
	if !m.isActive() {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if r, err := m.ask(ctx, "/status"); err == nil {
		_ = json.NewDecoder(r.Body).Decode(&out)
		_ = r.Body.Close()
	}
	return out
}
