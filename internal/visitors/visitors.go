// Package visitors lets people sign in at the firewall before they reach a
// published server. The proxy asks nobody for each request: it has a list of
// who may enter where, which this package keeps up to date.
package visitors

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/auth"
	"github.com/piwi3910/NG-Firewall/internal/identity"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/render"
	"github.com/piwi3910/NG-Firewall/internal/store"
)

const (
	tick = 5 * time.Second
	// The proxy reads the list from the file when it loads a configuration, and
	// a change of that moment can get lost. So it gets the list again for so long.
	settle = 30 * time.Second
	// One user can have so many sessions, and there can be so many in total.
	maxPerUser  = 50
	maxSessions = 10000
	// codeTime is how long the way from the sign-in page back to a server may take.
	codeTime = time.Minute
)

// ErrNotFound is returned for a visitor who is not signed in.
var ErrNotFound = errors.New("this visitor is not signed in")

// Manager keeps who signed in, and serves the sign-in page.
type Manager struct {
	// Auth checks who people are.
	Auth *auth.Auth
	// Log writes to the audit record who signed in or failed to.
	Log func(user, address, detail string, err error)

	file, socket string
	wake         chan struct{}
	checks       chan struct{} // limits how many passwords are checked at once

	mu       sync.Mutex
	c        model.Config
	sessions map[string]*session // by the hash of the token
	codes    map[string]code     // by the hash of the code
	again    time.Time           // send the list again until then

	// apply is held while the list goes out, so that an older one cannot come last.
	apply sync.Mutex
	sent  string
	told  bool   // sent is what the proxy has, not only the empty start
	keep  string // file with the sessions while the service starts again
	saved []byte
}

type session struct {
	proof   auth.Proof
	address string
	since   time.Time
}

// kept is a session in the file. The token cannot be found from its hash.
type kept struct {
	Proof   auth.Proof `json:"proof"`
	Address string     `json:"address"`
	Since   time.Time  `json:"since"`
}

// code brings a token from the name where people sign in to that of a server.
type code struct {
	token   string
	host    string
	state   string // digest of a cookie, so that only the same browser can use it
	expires time.Time
}

// New returns a manager for the proxy that reads its list from file and
// listens on socket.
func New(file, socket string) *Manager {
	return &Manager{
		Log: func(string, string, string, error) {}, file: file, socket: socket,
		wake: make(chan struct{}, 1), checks: make(chan struct{}, 4),
		sessions: map[string]*session{}, codes: map[string]code{},
	}
}

// Keep stores sessions in a file, and begins with those in it, so that visitors
// stay signed in over an update. Call it before Run.
func (m *Manager) Keep(file string) {
	var l map[string]kept
	if err := store.ReadJSON(file, &l); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the visitors of before are unreadable", "error", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keep = file
	if len(l) > 0 {
		m.saved = []byte{} // so that signing out the last one is written
	}
	for hash, k := range l {
		m.sessions[hash] = &session{proof: k.Proof, address: k.Address, since: k.Since}
	}
}

// save writes the sessions to the file if they changed. It needs m.apply.
func (m *Manager) save() error {
	if m.keep == "" {
		return nil
	}
	m.mu.Lock()
	l := map[string]kept{}
	for hash, s := range m.sessions {
		l[hash] = kept{s.proof, s.address, s.since}
	}
	m.mu.Unlock()
	b, err := json.Marshal(l)
	if err != nil || bytes.Equal(b, m.saved) || len(l) == 0 && m.saved == nil {
		return err
	}
	if err := store.Write(m.keep, b, 0o600); err != nil {
		return err
	}
	m.saved = b
	return nil
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Prepare is part of engine.Follower. The proxy does not start without the file.
func (m *Manager) Prepare(c model.Config) error {
	if len(model.ForVisitors(c)) == 0 {
		return nil
	}
	if _, err := os.Stat(m.file); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.file), 0o755); err != nil {
		return err
	}
	return store.Write(m.file, nil, 0o600)
}

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.c = c
	m.again = time.Now().Add(settle)
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) config() model.Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.c
}

// may reports whether a visitor may use a published service.
func may(c model.Config, s api.PublishedService, who auth.Caller, groups []string) bool {
	users := model.List(s.Users)
	return !who.NeedsTwoFactor && (len(users) == 0 || identity.Matches(c, users, who.Name, groups))
}

// list writes what the proxy has to know, and forgets who is out. It needs m.mu.
func (m *Manager) list() string {
	services := model.ForVisitors(m.c)
	var lines []string
	for hash, s := range m.sessions {
		who, ok := s.proof.Caller(m.c)
		if !ok || len(services) == 0 {
			delete(m.sessions, hash)
			continue
		}
		for _, x := range services {
			if may(m.c, x, who, s.proof.Groups()) {
				lines = append(lines, fmt.Sprintf("%s %d|%s\n", render.VisitorKey(x.Name, hash), who.Expires.Unix(), url.PathEscape(who.Name)))
			}
		}
	}
	slices.Sort(lines)
	return strings.Join(lines, "")
}

// refresh tells the proxy who may enter.
func (m *Manager) refresh(ctx context.Context) error {
	m.apply.Lock()
	defer m.apply.Unlock()
	m.mu.Lock()
	now := time.Now()
	for k, c := range m.codes {
		if now.After(c.expires) {
			delete(m.codes, k)
		}
	}
	on := len(model.ForVisitors(m.c)) > 0
	text := m.list()
	again := on && now.Before(m.again)
	m.mu.Unlock()
	if err := m.save(); err != nil {
		slog.Error("the visitors are not saved", "error", err)
	}
	// What is there from before the service started can be out of date.
	first := !m.told
	if _, err := os.Stat(m.file); first && !on && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if text == m.sent && !again && !first {
		return nil
	}
	if text != m.sent || first {
		// First the file, because the proxy can load it at any moment.
		if err := store.Write(m.file, []byte(text), 0o600); err != nil {
			return err
		}
	}
	if on {
		if err := m.send(ctx, text); err != nil {
			return err
		}
	}
	m.sent, m.told = text, true
	return nil
}

// send replaces the list in the running proxy at one moment.
func (m *Manager) send(ctx context.Context, text string) error {
	answer, err := m.ask(ctx, "prepare map "+m.file+"\n")
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, errRefused) {
		return nil // it is not running, and reads the file when it starts
	}
	if err != nil {
		return err
	}
	_, version, ok := strings.Cut(answer, "New version created: ")
	if !ok {
		return fmt.Errorf("the proxy answered %q", answer)
	}
	// It takes about 16 KB at once.
	for part := range slices.Chunk(strings.SplitAfter(text, "\n"), 50) {
		lines := strings.Join(part, "")
		if lines == "" {
			continue
		}
		if answer, err = m.ask(ctx, "add map @"+version+" "+m.file+" <<\n"+lines+"\n"); err == nil && answer != "" {
			err = fmt.Errorf("the proxy answered %q", answer)
		}
		if err != nil {
			return err
		}
	}
	if answer, err = m.ask(ctx, "commit map @"+version+" "+m.file+"\n"); err == nil && answer != "" {
		err = fmt.Errorf("the proxy answered %q", answer)
	}
	return err
}

func (m *Manager) ask(ctx context.Context, command string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "unix", m.socket)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	end, _ := ctx.Deadline()
	_ = conn.SetDeadline(end)
	if _, err := io.WriteString(conn, command); err != nil {
		return "", err
	}
	b, err := io.ReadAll(bufio.NewReader(conn))
	return strings.TrimSpace(string(b)), err
}

// Run serves the page while a policy asks visitors to sign in.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	p := &server{m: m}
	defer p.stop()
	for {
		p.keep(ctx, len(model.ForVisitors(m.config())) > 0)
		if err := m.refresh(ctx); err != nil {
			slog.Error("the proxy does not know which visitors signed in", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-t.C:
		}
	}
}

// find returns who has a token.
func (m *Manager) find(token string) (auth.Caller, []string, bool) {
	if token == "" {
		return auth.Caller{}, nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[digest(token)]
	if s == nil {
		return auth.Caller{}, nil, false
	}
	who, ok := s.proof.Caller(m.c)
	return who, s.proof.Groups(), ok
}

// add starts a session.
func (m *Manager) add(token, address string, p auth.Proof) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	who, _ := p.Caller(m.c)
	if len(m.sessions) >= maxSessions {
		return errors.New("too many visitors are signed in. Try again later")
	}
	oldest, n := "", 0
	for k, s := range m.sessions {
		if o, _ := s.proof.Caller(m.c); o.Name == who.Name {
			n++
			if oldest == "" || s.since.Before(m.sessions[oldest].since) {
				oldest = k
			}
		}
	}
	if n >= maxPerUser {
		delete(m.sessions, oldest)
	}
	m.sessions[digest(token)] = &session{proof: p, address: address, since: time.Now().UTC()}
	return nil
}

// leave ends the session with a token.
func (m *Manager) leave(ctx context.Context, token string) error {
	m.mu.Lock()
	delete(m.sessions, digest(token))
	m.mu.Unlock()
	return m.refresh(ctx)
}

// End signs a visitor out everywhere.
func (m *Manager) End(ctx context.Context, user string) error {
	m.mu.Lock()
	found := false
	for k, s := range m.sessions {
		if who, _ := s.proof.Caller(m.c); who.Name == user {
			delete(m.sessions, k)
			found = true
		}
	}
	m.mu.Unlock()
	if !found {
		return ErrNotFound
	}
	return m.refresh(ctx)
}

// Status lists who is signed in, the newest first.
func (m *Manager) Status() []api.Visitor {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.Visitor{}
	for _, s := range m.sessions {
		who, ok := s.proof.Caller(m.c)
		if !ok {
			continue
		}
		v := api.Visitor{User: who.Name, Address: s.address, Since: s.since, Until: who.Expires.UTC(), Servers: []string{}}
		if who.Provider != "" {
			v.Source = &who.Provider
		}
		for _, x := range model.ForVisitors(m.c) {
			if n := model.PolicyOf(x.Name); may(m.c, x, who, s.proof.Groups()) && !slices.Contains(v.Servers, n) {
				v.Servers = append(v.Servers, n)
			}
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b api.Visitor) int { return b.Since.Compare(a.Since) })
	return out
}
