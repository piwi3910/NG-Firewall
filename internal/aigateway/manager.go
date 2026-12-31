// Package aigateway gives the AI gateway, which is Fast LLM Proxy, its
// settings, tells the program in front of it who is who, and shows its screens
// in ours.
package aigateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/aigateway/front"
	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
	"github.com/piwi3910/NG-Firewall/internal/store"
)

// User is who runs the gateway inside its container.
const User = 65532

const (
	tick     = 3 * time.Second
	again    = time.Minute    // when to try settings again that were refused
	prices   = 24 * time.Hour // how often to look for new prices
	retry    = 15 * time.Minute
	patience = 2 * time.Minute // with a gateway that stops answering
	service  = "ngfw"          // the name of the firewall itself in the gateway
)

// Secrets are what the parts of the gateway know each other by, and what the
// keys of the services are encrypted with in its database.
type Secrets struct {
	Caller string `json:"caller"`
	Key    string `json:"key"`
	Token  string `json:"token"`
}

// ReadSecrets returns the secrets, once they were made.
func ReadSecrets(file string) (Secrets, error) {
	var s Secrets
	err := store.ReadJSON(file, &s)
	if err == nil && (s.Caller == "" || s.Key == "" || s.Token == "") {
		err = errors.New("the secrets of the gateway are not complete")
	}
	return s, err
}

// Manager looks after the gateway. It does nothing while the gateway is off.
type Manager struct {
	dir   string
	admin string // address of the settings and screens
	proxy string // address where requests go
	http  *http.Client
	front *http.Client
	wake  chan struct{}
	// Placed is called when files that the container needs are there.
	Placed func()
	// People works out who may use which profile now.
	People func(c model.Config) front.State

	// Only Run uses these.
	refused string // settings that the gateway did not take
	later   time.Time
	priced  time.Time // when to look for prices

	mu      sync.Mutex
	config  *model.Config // nothing while it is off
	secrets Secrets
	screens bool
	working bool
	worked  bool
	settled bool
	silent  time.Time // since when it does not answer
	err     string
}

// New creates a manager that keeps the state of the gateway in dir and finds
// the program in front of it at socket.
func New(dir, socket string) *Manager {
	return &Manager{
		dir: dir, wake: make(chan struct{}, 1), Placed: func() {},
		admin: fmt.Sprintf("http://127.0.0.1:%d", render.AiGatewayAdmin), proxy: fmt.Sprintf("http://127.0.0.1:%d", render.AiGatewayProxy),
		http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute}},
		front: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "unix", socket)
			},
		}},
		People: func(c model.Config) front.State { return people(c, nil, nil) },
	}
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.config, m.settled = nil, false
	if _, on := model.AiGateway(c); on {
		x := model.Clone(c)
		m.config = &x
	} else {
		m.screens, m.working, m.worked, m.err, m.silent = false, false, false, "", time.Time{}
	}
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) running() *model.Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config
}

// Status tells how the gateway is doing.
func (m *Manager) Status() api.AiGatewayStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := api.AiGatewayStatus{Enabled: m.config != nil, Working: m.working, Screens: m.screens, Settled: &m.settled}
	if err := m.fault(); err != nil {
		s.Error = model.Ptr(err.Error())
	}
	return s
}

// fault says what is wrong. The caller holds mu.
func (m *Manager) fault() error {
	switch {
	case m.err != "":
		return errors.New(m.err)
	case m.worked && !m.silent.IsZero() && time.Since(m.silent) > patience:
		return errors.New("the gateway does not answer")
	}
	return nil
}

// Ready says for the list of modules whether the gateway does its work.
func (m *Manager) Ready(context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.working, m.fault()
}

// Run works until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	for {
		wait := make(<-chan time.Time)
		if c := m.running(); c != nil {
			m.step(ctx, *c)
			wait = time.After(tick)
		}
		select {
		case <-ctx.Done():
			return
		case <-wait:
		case <-m.wake:
		}
	}
}

// step brings the gateway closer to what it has to be.
func (m *Manager) step(ctx context.Context, c model.Config) {
	s, err := m.files()
	if err != nil {
		m.report(false, false, false, fmt.Errorf("the files of the gateway cannot be written: %w", err))
		return
	}
	who := m.People(c)
	who.Secret = s.Caller
	g, _ := model.AiGateway(c)
	settled, screens, err := m.sync(ctx, s, g)
	who.Settled = settled
	told := m.tell(ctx, who)
	if ctx.Err() != nil {
		return
	}
	m.report(told == nil && m.alive(ctx), screens, settled, err)
	if settled && time.Now().After(m.priced) {
		m.price(ctx, s)
	}
}

func (m *Manager) report(working, screens, settled bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.config == nil {
		return // it was just turned off
	}
	// Without its settings it knows no profile yet, so nobody gets an answer.
	m.working = working && (settled || m.worked)
	m.screens, m.settled, m.err = screens, settled, ""
	if err != nil {
		m.err = err.Error()
	}
	switch {
	case m.working:
		m.worked, m.silent = true, time.Time{}
	case m.silent.IsZero():
		m.silent = time.Now()
	}
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// files makes what the container needs before it can start.
func (m *Manager) files() (Secrets, error) {
	for _, d := range []struct {
		path string
		mode fs.FileMode
		user int
	}{{m.dir, 0o755, 0}, {filepath.Join(m.dir, "state"), 0o700, User}} {
		if st, err := os.Stat(d.path); err == nil && st.Mode().Perm() == d.mode {
			continue
		}
		if err := errors.Join(os.MkdirAll(d.path, d.mode), os.Chmod(d.path, d.mode), os.Chown(d.path, d.user, d.user)); err != nil {
			return Secrets{}, err
		}
	}
	file := filepath.Join(m.dir, filepath.Base(render.AiGatewaySecrets))
	s, err := ReadSecrets(file)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("the secrets of the AI gateway are made again", "error", err)
		}
		s = Secrets{Caller: random(), Key: random(), Token: random()}
		if err := store.WriteJSON(file, s); err != nil {
			return s, err
		}
		if err := os.Chmod(file, 0o600); err != nil {
			return s, err
		}
		m.Placed()
	}
	m.mu.Lock()
	m.secrets = s
	m.mu.Unlock()
	return s, nil
}

// tell gives the program in front who is who, if it does not know that yet.
func (m *Manager) tell(ctx context.Context, s front.State) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://front/state", nil)
	if err != nil {
		return err
	}
	a, err := m.front.Do(r)
	if err != nil {
		return err
	}
	have, err := io.ReadAll(io.LimitReader(a.Body, 100))
	_ = a.Body.Close()
	if err != nil || string(have) == s.Hash() {
		return err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if r, err = http.NewRequestWithContext(ctx, http.MethodPut, "http://front/state", bytes.NewReader(b)); err != nil {
		return err
	}
	if a, err = m.front.Do(r); err != nil {
		return err
	}
	defer a.Body.Close()
	if a.StatusCode != http.StatusOK {
		text, _ := io.ReadAll(io.LimitReader(a.Body, 1000))
		err = fmt.Errorf("the front of the AI gateway: %s", strings.TrimSpace(string(text)))
		slog.Error("nobody can use the AI gateway", "error", err)
	}
	return err
}

func (m *Manager) alive(ctx context.Context) bool {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, m.proxy+"/livez", nil)
	if err != nil {
		return false
	}
	a, err := m.http.Do(r)
	if err != nil {
		return false
	}
	_ = a.Body.Close()
	return a.StatusCode < 300
}

func signIn(s Secrets, user, role string) string {
	return front.Sign(s.Caller, map[string]any{"exp": time.Now().Add(time.Minute).Unix(), "user": user, "role": role})
}

type refusal struct {
	code    int
	message string
}

func (r *refusal) Error() string {
	if r.message == "" {
		return fmt.Sprintf("the gateway answered with status %d", r.code)
	}
	return r.message
}

func (m *Manager) call(ctx context.Context, s Secrets, method, path string, body []byte, out any) error {
	r, err := http.NewRequestWithContext(ctx, method, m.admin+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set(front.AdminHeader, signIn(s, service, "operator"))
	r.Header.Set("Content-Type", "application/json")
	a, err := m.http.Do(r)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	b, err := io.ReadAll(io.LimitReader(a.Body, 4<<20))
	if err != nil {
		return err
	}
	if a.StatusCode >= 300 {
		return &refusal{a.StatusCode, reason(b)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// reason finds the text in an answer that is an error.
func reason(b []byte) string {
	var x struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(b, &x) != nil {
		return strings.TrimSpace(string(b[:min(len(b), 300)]))
	}
	var text string
	if json.Unmarshal(x.Error, &text) == nil {
		return text
	}
	var deep struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(x.Error, &deep)
	return deep.Message
}

// sync gives the gateway the settings of g if it has others. The configuration
// of the firewall always counts, also after the gateway lost its database.
func (m *Manager) sync(ctx context.Context, s Secrets, g api.AiGateway) (settled, screens bool, err error) {
	b, err := json.Marshal(settings(g))
	if err != nil {
		return false, false, err
	}
	want := fmt.Sprintf("%x", sha256.Sum256(b))
	var have struct {
		Digest *string `json:"digest"`
	}
	if err := m.call(ctx, s, http.MethodGet, "/admin/settings", nil, &have); err != nil {
		var no *refusal
		if errors.As(err, &no) {
			return false, false, fmt.Errorf("the gateway does not show its settings: %w", err)
		}
		slog.Debug("the AI gateway does not answer", "error", err)
		return false, false, nil // it may still be starting
	}
	if have.Digest != nil && *have.Digest == want {
		return true, true, nil
	}
	if m.refused == want && time.Now().Before(m.later) {
		m.mu.Lock()
		defer m.mu.Unlock()
		return false, true, errors.New(m.err)
	}
	if err := m.call(ctx, s, http.MethodPut, "/admin/settings", b, nil); err != nil {
		var no *refusal
		if errors.As(err, &no) {
			m.refused, m.later = want, time.Now().Add(again)
			return false, true, fmt.Errorf("the gateway does not take the settings: %w", err)
		}
		return false, false, nil
	}
	slog.Info("the AI gateway has new settings")
	m.refused, m.priced = "", time.Time{}
	return true, true, nil
}

// price lets the gateway look up what the models cost, for budgets and the
// usage screens. It works without.
func (m *Manager) price(ctx context.Context, s Secrets) {
	m.priced = time.Now().Add(prices)
	if err := m.call(ctx, s, http.MethodPost, "/admin/prices/sync", []byte(`{"source":"both","overwrite":true,"dry_run":false}`), nil); err != nil {
		slog.Warn("the prices of AI models cannot be downloaded", "error", err)
		m.priced = time.Now().Add(retry)
	}
}
