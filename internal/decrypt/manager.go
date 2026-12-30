package decrypt

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/store"
)

// AuthorityFile is the certificate authority, in the directory of the manager.
const AuthorityFile = "authority.pem"

// ErrNoAuthority means that decryption was never switched on.
var ErrNoAuthority = errors.New("this firewall does not decrypt, so there is no certificate to trust")

// Manager is the part of decryption in ngfwd. It keeps the authority and
// collects the reports of the proxy.
type Manager struct {
	dir    string
	client *http.Client

	mu     sync.Mutex
	active bool
	chosen map[string]int64
	wake   chan struct{}
}

// NewManager keeps files in dir and finds the proxy at socket.
func NewManager(dir, socket string) *Manager {
	return &Manager{dir: dir, wake: make(chan struct{}, 1), client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		},
	}}}
}

// Prepare makes the authority, because the proxy does not start without it.
// It stays the same afterwards, since devices trust it.
func (m *Manager) Prepare(c model.Config) error {
	if !model.Decrypts(c) {
		return nil
	}
	path := filepath.Join(m.dir, AuthorityFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if b, err = NewAuthority(c.System.Hostname); err == nil {
			err = errors.Join(os.MkdirAll(m.dir, 0o700), store.Write(path, b, 0o600))
		}
	}
	if err == nil {
		_, _, err = ParseAuthority(b)
	}
	if err != nil {
		return fmt.Errorf("the authority for decryption: %w", err)
	}
	return nil
}

// Running takes over a configuration that came into force.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.active = model.Decrypts(c)
	m.chosen = map[string]int64{}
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

// Run gives the reports of the proxy to take until ctx ends.
func (m *Manager) Run(ctx context.Context, take func(Report)) {
	for ctx.Err() == nil {
		if !m.isActive() {
			select {
			case <-ctx.Done():
			case <-m.wake:
			}
			continue
		}
		if r, err := m.ask(ctx, http.MethodGet, "/reports"); err == nil {
			in := json.NewDecoder(r.Body)
			for {
				var x Report
				if in.Decode(&x) != nil {
					break
				}
				if x.Decision != nil {
					m.mu.Lock()
					m.chosen[x.Decision.Policy]++
					m.mu.Unlock()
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

func (m *Manager) ask(ctx context.Context, method, path string) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, "http://proxy"+path, nil)
	if err != nil {
		return nil, err
	}
	return m.client.Do(r)
}

// Matches returns how many connections the proxy assigned to a policy since the
// configuration came into force. The rules cannot count them.
func (m *Manager) Matches(policy string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.chosen[policy]
}

// Status asks the proxy how it is doing.
func (m *Manager) Status(ctx context.Context) api.DecryptionStatus {
	out := api.DecryptionStatus{Learned: []api.DecryptionRefusal{}}
	if m.isActive() {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if r, err := m.ask(ctx, http.MethodGet, "/status"); err == nil {
			_ = json.NewDecoder(r.Body).Decode(&out)
			_ = r.Body.Close()
		}
	}
	if a, _, err := m.Authority(); err == nil {
		out.Authority = &a
	}
	return out
}

// Forget makes the proxy try again what refused to be decrypted.
func (m *Manager) Forget(ctx context.Context) error {
	if !m.isActive() {
		return nil
	}
	r, err := m.ask(ctx, http.MethodDelete, "/learned")
	if err != nil {
		return errors.New("the proxy that decrypts does not answer")
	}
	return r.Body.Close()
}

// Authority returns what devices have to trust, also as a certificate in DER
// format.
func (m *Manager) Authority() (api.DecryptionAuthority, []byte, error) {
	b, err := os.ReadFile(filepath.Join(m.dir, AuthorityFile))
	if errors.Is(err, fs.ErrNotExist) {
		return api.DecryptionAuthority{}, nil, ErrNoAuthority
	} else if err != nil {
		return api.DecryptionAuthority{}, nil, err
	}
	p, _ := pem.Decode(b)
	c, _, err := ParseAuthority(b)
	if err != nil {
		return api.DecryptionAuthority{}, nil, err
	}
	return api.DecryptionAuthority{Name: c.Subject.CommonName, Fingerprint: Fingerprint(c), Expires: c.NotAfter}, p.Bytes, nil
}
