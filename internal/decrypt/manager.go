package decrypt

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/malware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// AuthorityFile is the certificate authority, in the directory of the manager.
const AuthorityFile = "authority.pem"

// MadeFile is the authority that the firewall made itself, while another one from
// the configuration takes its place.
const MadeFile = "made.pem"

// ErrNoAuthority means that nobody asked for the authority yet.
var ErrNoAuthority = errors.New("this firewall has made no certificate to trust yet")

// Manager is the part of decryption in kvguardd. It keeps the authority and
// collects the reports of the proxy.
type Manager struct {
	dir    string
	client *http.Client
	// Own returns the certificates for our own servers, each with its key.
	Own func() [][]byte

	making sync.Mutex
	trust  trust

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
	return m.Make(c.System.Hostname)
}

// Make makes the authority of a firewall with this name, unless it is there.
func (m *Manager) Make(host string) error {
	m.making.Lock()
	defer m.making.Unlock()
	path := filepath.Join(m.dir, AuthorityFile)
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if b, err = NewAuthority(host); err == nil {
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
	if err := m.choose(c); err != nil {
		slog.Error("the chosen authority does not sign for opened connections", "error", err)
	}
	select {
	case m.wake <- struct{}{}:
	default:
	}
	m.Certificates()
}

// choose puts the authority in place that c names, or the one that we made.
func (m *Manager) choose(c model.Config) error {
	m.making.Lock()
	defer m.making.Unlock()
	path, made := filepath.Join(m.dir, AuthorityFile), filepath.Join(m.dir, MadeFile)
	own, err := os.ReadFile(made)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	a := model.Inspection(c)
	if a == nil {
		if own == nil {
			return nil
		}
		if err := store.Write(path, own, 0o600); err != nil {
			return err
		}
		return os.Remove(made)
	}
	p, err := model.Authority(*a)
	if err != nil {
		return err
	}
	b, err := model.PairPEM(p)
	if err != nil {
		return err
	}
	if own == nil {
		// Devices may trust ours already, so it stays for later.
		if own, err = os.ReadFile(path); errors.Is(err, fs.ErrNotExist) {
			own, err = NewAuthority(c.System.Hostname)
		}
		if err == nil {
			err = errors.Join(os.MkdirAll(m.dir, 0o700), store.Write(made, own, 0o600))
		}
		if err != nil {
			return err
		}
	}
	return store.Write(path, b, 0o600)
}

// Certificates tells the proxy about the authority and new certificates of our own servers.
func (m *Manager) Certificates() {
	if m.isActive() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = m.sendCertificates(ctx) // Run does it again when the proxy starts
		}()
	}
}

func (m *Manager) sendCertificates(ctx context.Context) error {
	if b, err := os.ReadFile(filepath.Join(m.dir, AuthorityFile)); err == nil {
		r, err := m.send(ctx, http.MethodPut, "/authority", bytes.NewReader(b))
		if err != nil {
			return err
		}
		_ = r.Body.Close()
	}
	l := [][]byte{}
	if m.Own != nil {
		l = append(l, m.Own()...)
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	r, err := m.send(ctx, http.MethodPut, "/certificates", bytes.NewReader(b))
	if err != nil {
		return err
	}
	return r.Body.Close()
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
			_ = m.sendCertificates(ctx)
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
	return m.send(ctx, method, path, nil)
}

func (m *Manager) send(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, "http://proxy"+path, body)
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

// Scans asks the proxy how many files it had scanned.
func (m *Manager) Scans(ctx context.Context) (out malware.Counts) {
	if m.isActive() {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if r, err := m.ask(ctx, http.MethodGet, "/scans"); err == nil {
			_ = json.NewDecoder(r.Body).Decode(&out)
			_ = r.Body.Close()
		}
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
