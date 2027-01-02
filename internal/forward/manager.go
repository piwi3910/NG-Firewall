package forward

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Manager is the part of the proxy in kvguardd. It answers who may use the proxy
// and knows who is behind an address.
type Manager struct {
	client *http.Client
	// Check says who has this name and password, or that they are wrong.
	Check func(addr, user, password string) (known identity.Entry, wrong bool, err error)
	// Known takes over who is where. It returns once policies go by it.
	Known func([]identity.Entry)
	// Refused gets what the proxy did not do for a device.
	Refused func(Refusal)

	wake chan struct{}

	mu     sync.Mutex
	active bool
	server api.ProxyServer
	people map[netip.Addr]known
}

type known struct {
	identity.Entry
	until time.Time
}

// NewManager finds the proxy at socket.
func NewManager(socket string) *Manager {
	return &Manager{wake: make(chan struct{}, 1), people: map[netip.Addr]known{}, client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		},
	}}}
}

// Prepare has nothing to do.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running takes over a configuration that came into force.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.server, m.active = model.ProxyServer(model.Effective(c))
	if !m.active || !model.Bool(m.server.SignIn) {
		clear(m.people)
	}
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) get(ctx context.Context, path string) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://proxy"+path, nil)
	if err != nil {
		return nil, err
	}
	a, err := m.client.Do(r)
	if err == nil && a.StatusCode != http.StatusOK {
		_ = a.Body.Close()
		err = fmt.Errorf("the proxy answered %s", a.Status)
	}
	return a, err
}

// Run listens to the proxy until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() {
		follow(ctx, m, "/questions", func(q Question) { go m.answer(ctx, q) })
	})
	wg.Go(func() {
		follow(ctx, m, "/refusals", func(r Refusal) {
			if m.Refused != nil {
				m.Refused(r)
			}
		})
	})
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wake:
		}
		m.tell()
	}
}

// follow hands on what the proxy says at path, one value on each line.
func follow[T any](ctx context.Context, m *Manager, path string, each func(T)) {
	for ctx.Err() == nil {
		m.mu.Lock()
		on := m.active
		m.mu.Unlock()
		if on {
			if a, err := m.get(ctx, path); err == nil {
				for d := json.NewDecoder(a.Body); ; {
					var x T
					if d.Decode(&x) != nil {
						break
					}
					each(x)
				}
				_ = a.Body.Close()
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func (m *Manager) answer(ctx context.Context, q Question) {
	a := Answer{ID: q.ID}
	addr, err := netip.ParseAddr(q.Address)
	m.mu.Lock()
	on := m.active && model.Bool(m.server.SignIn)
	before, was := m.people[addr]
	m.mu.Unlock()
	if err != nil || !on {
		return
	}
	who, wrong, err := m.Check(q.Address, q.User, q.Password)
	m.mu.Lock()
	switch {
	case err == nil:
		who.Addr = addr
		m.people[addr] = known{who, time.Now().Add(PersonFor)}
		a.OK = true
	case wrong:
		if was && before.User == q.User {
			delete(m.people, addr)
		}
		a.Wrong = true
	case was && before.User == q.User:
		// An outside service that is down for a moment does not sign anybody out.
		before.until = time.Now().Add(PersonFor)
		m.people[addr] = before
	}
	m.mu.Unlock()
	// Before the proxy goes on, because the next connection needs it.
	m.tell()
	b, _ := json.Marshal(a)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://proxy/answer", bytes.NewReader(b))
	if err != nil {
		return
	}
	if x, err := m.client.Do(r); err == nil {
		_ = x.Body.Close()
	}
}

// tell says who is where now.
func (m *Manager) tell() {
	m.mu.Lock()
	var out []identity.Entry
	for a, k := range m.people {
		if time.Now().After(k.until) {
			delete(m.people, a)
			continue
		}
		out = append(out, k.Entry)
	}
	m.mu.Unlock()
	if m.Known != nil {
		m.Known(out)
	}
}

// Status says what the proxy does now.
func (m *Manager) Status(ctx context.Context) api.ProxyServerStatus {
	m.mu.Lock()
	on, p := m.active, m.server
	m.mu.Unlock()
	out := api.ProxyServerStatus{Active: on, Protocols: []api.ProxyProtocolStatus{}, Clients: []api.ProxyClient{}}
	if !on {
		return out
	}
	s, err := m.ask(ctx)
	out.Running = err == nil
	for _, k := range model.List(p.Protocols) {
		out.Protocols = append(out.Protocols, api.ProxyProtocolStatus{Protocol: k, Port: model.ProxyPort(p, k), Open: s.Open[Protocol(k)], Total: s.Total[Protocol(k)]})
	}
	out.Refused, out.Failed = s.Refused, s.Failed
	for _, c := range s.Clients {
		x := api.ProxyClient{Address: c.Address, Open: c.Open, Total: c.Total, Seen: c.Seen}
		if c.User != "" {
			x.User = &c.User
		}
		out.Clients = append(out.Clients, x)
	}
	return out
}

func (m *Manager) ask(ctx context.Context) (s Status, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	a, err := m.get(ctx, "/status")
	if err != nil {
		return s, err
	}
	defer a.Body.Close()
	return s, json.NewDecoder(a.Body).Decode(&s)
}
