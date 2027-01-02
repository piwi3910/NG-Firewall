// Package dnsfilter gives the DNS filter, which is Nexora, its settings, sends
// questions to it while it works, and shows its screens in ours.
package dnsfilter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// The users inside the containers.
const (
	ManagerUser = 65532
	EngineUser  = 10001
)

const (
	tick     = 5 * time.Second
	settled  = 15 * time.Second // how often to look when nothing is to be done
	again    = time.Minute      // when to try settings again that were refused
	probe    = time.Second
	failures = 3  // of the probe, before devices get answers without the filter
	whole    = 60 // every so many probes ask for a name. That ends up in the log of the filter
	joinTime = time.Hour
	patience = 5 * time.Minute // with a manager that does not answer
	service  = "kvguard"       // the name of the firewall itself in the filter
)

// Manager looks after the filter. It does nothing while the filter is off.
type Manager struct {
	dir  string
	web  string // address of the manager of the filter
	key  ed25519.PrivateKey
	http *http.Client
	wake chan struct{}
	// forgot is set when somebody dropped a suspicious device.
	forgot atomic.Bool
	// own are the domains that the filter must ask the firewall about.
	own atomic.Pointer[[]string]
	// Nft runs commands of nft. Placed is called when files that the containers
	// read are there or changed.
	Nft    func(ctx context.Context, script string) error
	Placed func()
	// Change commits a change of the running configuration at once.
	Change func(ctx context.Context, user, comment string, change func(c *model.Config) error) error
	// Reread lets the DNS server of the firewall read which domains are stopped.
	Reread func(ctx context.Context) error
	// Report tells about a suspicious device.
	Report func(device netip.Addr, text string)
	// Blocked says why nothing can be changed now, or is empty.
	Blocked func() string

	// work is held while the settings of the filter change. Do not take it
	// from a function that the engine calls.
	work    sync.Mutex
	refused string // settings that the filter did not take
	retry   time.Time
	early   time.Time // when to ask again for views that could not be served yet

	mu        sync.Mutex
	config    *api.DnsFilter // nothing while it is off, and with the overrides of now
	base      *api.DnsFilter // without them
	overrides []api.ThreatOverride
	allowed   []string // domains that overrides allow now
	blocked   []string // and block
	filtering bool
	screens   bool
	settled   bool
	err       string
	worked    bool
	silent    time.Time // since when the manager of the filter does not answer
	inside    []string  // domains that inside servers answer
	fixed     []string  // domains that only the firewall knows
	stopped   []string  // domains that a device used in a suspicious way
	finds     []*api.DnsFind
	changed   bool // finds are not on disk yet
}

// applied is what the filter was last told, to notice changes that were made
// in the filter itself.
type applied struct {
	Settings string `json:"settings"`
	Digest   string `json:"digest"`
}

// New creates a manager that keeps the state of the filter in dir.
func New(dir string) *Manager {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // there is no randomness
	}
	m := &Manager{
		dir: dir, web: fmt.Sprintf("http://127.0.0.1:%d", render.DnsFilterWeb), key: key, wake: make(chan struct{}, 1),
		http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute}},
		Nft:  func(context.Context, string) error { return nil }, Placed: func() {},
		Change:  func(context.Context, string, string, func(*model.Config) error) error { return errors.ErrUnsupported },
		Blocked: func() string { return "" },
		Reread:  func(context.Context) error { return nil },
		Report:  func(netip.Addr, string) {},
	}
	m.own.Store(&[]string{})
	m.load()
	return m
}

func (m *Manager) path(p ...string) string {
	return filepath.Join(append([]string{m.dir}, p...)...)
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower. The rules were just loaded again, which
// forgets that the filter works.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config, m.base, m.overrides, m.settled, m.inside = nil, nil, nil, false, nil
	if d := model.Str(c.Dns.Domain); d != "" {
		m.inside = append(m.inside, domain(d))
	}
	for _, d := range model.List(c.Dns.Domains) {
		m.inside = append(m.inside, domain(d.Name))
	}
	m.fixed = ownDomains(c)
	m.reown()
	if model.DnsFiltering(c) {
		f := *model.Clone(c).DnsFilter
		m.base = &f
		if c.ThreatBlocking != nil {
			m.overrides = model.List(model.Clone(c).ThreatBlocking.Overrides)
		}
	} else {
		m.filtering, m.screens, m.worked, m.err, m.silent = false, false, false, "", time.Time{}
	}
	m.override()
	if m.filtering {
		m.direct(true)
	}
	m.poke()
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// reown gathers the domains that the filter asks the firewall about. The
// caller holds mu.
func (m *Manager) reown() {
	own := slices.Concat(m.fixed, m.stopped)
	slices.Sort(own)
	own = slices.Compact(own)
	m.own.Store(&own)
}

// direct sends questions to the filter or past it.
func (m *Manager) direct(on bool) {
	script := render.DnsFilterOff
	if on {
		script = render.DnsFilterOn
	}
	if err := m.Nft(context.Background(), script); err != nil {
		slog.Error("DNS cannot be sent to the filter or past it", "on", on, "error", err)
	}
}

func (m *Manager) settings() *api.DnsFilter {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config
}

// Status tells how the filter is doing.
func (m *Manager) Status() api.DnsFilterStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := api.DnsFilterStatus{Enabled: m.config != nil, Filtering: m.filtering, Screens: m.screens, Settled: &m.settled}
	if m.err != "" {
		s.Error = model.Ptr(m.err)
	} else if m.stuck() {
		s.Error = model.Ptr(errStuck.Error())
	}
	return s
}

var errStuck = errors.New("the manager of the filter does not answer. The filter goes on with its earlier settings, but changes do not reach it")

// stuck reports whether the filter works without its manager for too long. The
// caller holds mu.
func (m *Manager) stuck() bool {
	return m.filtering && !m.silent.IsZero() && time.Since(m.silent) > patience
}

// Ready says for the list of modules whether the filter does its work.
func (m *Manager) Ready(context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.err != "":
		return false, errors.New(m.err)
	case !m.filtering && m.worked:
		return false, errors.New("the filter does not answer. Devices get answers without it")
	case m.stuck():
		return false, errStuck
	}
	return m.filtering, nil
}

// Run works until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	go m.watch(ctx)
	go m.search(ctx)
	for {
		wait := make(<-chan time.Time)
		if m.settings() != nil {
			every := tick
			if m.step(ctx) {
				every = settled
			}
			wait = time.After(every)
		}
		select {
		case <-ctx.Done():
			return
		case <-wait:
		case <-m.wake:
		}
	}
}

// watch finds out whether the filter answers, and lets devices ask it only
// then.
func (m *Manager) watch(ctx context.Context) {
	missed, looks, working := 0, 0, false
	for {
		wait := probe
		if m.settings() == nil {
			missed, wait, working = 0, 2*time.Second, false
		} else {
			err := m.answers(ctx, !working || missed > 0 || looks%whole == 0)
			if ctx.Err() != nil {
				return
			}
			looks++
			m.mu.Lock()
			switch {
			case m.config == nil: // it was just turned off
			case err == nil:
				missed = 0
				// The rules can have been loaded again without telling us, such
				// as after a port appeared.
				if !m.filtering || looks%5 == 0 {
					m.direct(true)
				}
				if !m.filtering {
					slog.Info("DNS is filtered")
					m.filtering, m.worked = true, true
					forget(ctx)
				}
			case m.filtering:
				if missed++; missed >= failures {
					slog.Error("the DNS filter does not answer, so devices get answers without it", "error", err)
					m.direct(false)
					m.filtering = false
					forget(ctx)
				}
			}
			working = m.filtering
			m.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// forget ends what the kernel remembers about questions, so that a device that
// asks again from the same port gets the new way.
func forget(ctx context.Context) {
	// It fails when there is nothing to forget.
	_ = exec.CommandContext(ctx, "conntrack", "-D", "-p", "udp", "--orig-port-dst", "53").Run()
}

// answers tests the filter. The whole test asks for a name that dnsmasq on
// this machine knows. The other one only asks whether anybody is there.
func (m *Manager) answers(ctx context.Context, whole bool) error {
	ctx, cancel := context.WithTimeout(ctx, probe)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", fmt.Sprintf("127.0.0.1:%d", render.DnsFilterPort))
	if err != nil {
		return err
	}
	defer c.Close()
	end, _ := ctx.Deadline()
	_ = c.SetDeadline(end)
	var id [2]byte
	_, _ = rand.Read(id[:])
	ask := question(id, render.DnsFilterProbe)
	if !whole {
		ask = []byte{id[0], id[1], opStatus << 3, 11: 0}
	}
	if _, err := c.Write(ask); err != nil {
		return err
	}
	b := make([]byte, 1500)
	for {
		n, err := c.Read(b)
		if err != nil {
			return err
		}
		if n < 12 || !bytes.Equal(b[:2], id[:]) {
			continue
		}
		if !whole {
			return nil // it does not know this kind of question, and says so
		}
		if code := b[3] & 15; code != 0 || binary.BigEndian.Uint16(b[6:]) == 0 {
			return fmt.Errorf("it answered the test question with code %d", code)
		}
		return nil
	}
}

// opStatus is a kind of DNS message that asks how a server is doing. No server
// knows it.
const opStatus = 2

// question is a DNS message that asks for the IPv4 address of name.
func question(id [2]byte, name string) []byte {
	b := append(id[:], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for l := range bytes.SplitSeq([]byte(name), []byte(".")) {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0, 0, 1, 0, 1)
}

func (m *Manager) fault(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = ""
	if err != nil {
		if m.err = err.Error(); m.settled {
			m.settled = false
		}
	}
}

// step brings the filter closer to what it has to be, and reports whether
// nothing is left to do.
func (m *Manager) step(ctx context.Context) bool {
	if err := m.files(); err != nil {
		m.fault(fmt.Errorf("the files of the filter cannot be written: %w", err))
		return false
	}
	m.work.Lock()
	defer m.work.Unlock()
	now, err := m.read(ctx)
	m.heard(err)
	if err != nil {
		// The engine works without its manager, which may still be starting.
		slog.Debug("the manager of the DNS filter does not answer", "error", err)
		return false
	}
	if err := m.enroll(ctx); err != nil {
		m.fault(fmt.Errorf("the engine of the filter cannot join: %w", err))
		return false
	}
	err = m.sync(ctx, now, "Nexora", false, false)
	if ctx.Err() != nil {
		return false
	}
	m.fault(err)
	return err == nil
}

// heard remembers whether the manager of the filter answered.
func (m *Manager) heard(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.screens = err == nil
	if err == nil {
		m.silent = time.Time{}
	} else if m.silent.IsZero() {
		m.silent = time.Now()
	}
}

// files makes the directories that the containers use, and gives the filter
// the key to know us by.
func (m *Manager) files() error {
	for _, d := range []struct {
		path string
		mode fs.FileMode
		user int
	}{{m.dir, 0o755, 0}, {m.path("keys"), 0o755, 0}, {m.path("engine"), 0o755, 0}, {m.path("engine", "state"), 0o700, EngineUser}, {m.path("manager"), 0o700, ManagerUser}} {
		if st, err := os.Stat(d.path); err == nil && st.Mode().Perm() == d.mode {
			continue
		}
		if err := errors.Join(os.MkdirAll(d.path, d.mode), os.Chmod(d.path, d.mode), os.Chown(d.path, d.user, d.user)); err != nil {
			return err
		}
	}
	if err := m.secretKey(); err != nil {
		return err
	}
	der, err := x509.MarshalPKIXPublicKey(m.key.Public())
	if err != nil {
		return err
	}
	want := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	file := m.path("keys", "proxy.pub")
	if have, err := os.ReadFile(file); err == nil && bytes.Equal(have, want) {
		return nil
	}
	return store.Write(file, want, 0o644)
}

// secretKey makes the key with which the filter encrypts the secrets of its
// zones.
func (m *Manager) secretKey() error {
	file := m.path("manager", "secret.key")
	if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	if err := store.Write(file, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		return err
	}
	return os.Chown(file, ManagerUser, ManagerUser)
}

var notInName = regexp.MustCompile(`[^A-Za-z0-9._@-]`)

// token signs a user in to the filter. It counts for a minute, because a new
// one goes with every request.
func (m *Manager) token(user, role string) string {
	name := notInName.ReplaceAllString(user, "_")
	if len(name) > 64 {
		name = name[:64]
	}
	now := time.Now().Unix()
	b, _ := json.Marshal(map[string]any{"aud": "nexora", "sub": fmt.Sprintf("%x", sha256.Sum256([]byte(user))), "preferred_username": name, "role": role, "iat": now, "exp": now + 60})
	enc := base64.RawURLEncoding.EncodeToString
	text := enc([]byte(`{"alg":"EdDSA","typ":"JWT"}`)) + "." + enc(b)
	return text + "." + enc(ed25519.Sign(m.key, []byte(text)))
}

// refusal is an answer of the filter that is not what we wanted.
type refusal struct {
	code    int
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (r *refusal) Error() string {
	if r.Message == "" {
		return fmt.Sprintf("the filter answered with status %d", r.code)
	}
	return r.Message
}

func (m *Manager) call(ctx context.Context, method, path string, body, out any) error {
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		in = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, m.web+"/api/v1"+path, in)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+m.token(service, "admin"))
	r.Header.Set("Content-Type", "application/json")
	a, err := m.http.Do(r)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	b, err := io.ReadAll(io.LimitReader(a.Body, 32<<20))
	if err != nil {
		return err
	}
	if a.StatusCode >= 300 {
		bad := &refusal{code: a.StatusCode}
		_ = json.Unmarshal(b, bad)
		return bad
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// current are the settings that the filter has.
type current struct {
	Digest string   `json:"digest"`
	Config document `json:"config"`
}

func (m *Manager) read(ctx context.Context) (current, error) {
	var c current
	err := m.call(ctx, http.MethodGet, "/dns-config?include_secrets=true", nil, &c)
	return c, err
}

// enroll makes sure that the engine and the manager know each other, also
// after one of them lost its state.
func (m *Manager) enroll(ctx context.Context) error {
	var engines []struct {
		ID string `json:"id"`
	}
	if err := m.call(ctx, http.MethodGet, "/engines", nil, &engines); err != nil {
		return err
	}
	_, err := os.Stat(m.path("engine", "state", "identity"))
	known := err == nil
	if known && len(engines) > 0 {
		return nil
	}
	join := m.path("engine", "join-token")
	if st, err := os.Stat(join); err == nil && !known && time.Since(st.ModTime()) < joinTime-10*time.Minute {
		return nil // the engine can still use it
	}
	for _, e := range engines {
		if err := m.call(ctx, http.MethodDelete, "/engines/"+url.PathEscape(e.ID), nil, nil); err != nil {
			return err
		}
	}
	if known {
		// The manager started again from nothing, and knows no such engine.
		if err := os.RemoveAll(m.path("engine", "state")); err != nil {
			return err
		}
		if err := m.files(); err != nil {
			return err
		}
	}
	var made struct {
		Token string `json:"token"`
	}
	if err := m.call(ctx, http.MethodPost, "/join-tokens", map[string]any{"name": service, "ttl_seconds": int(joinTime.Seconds()), "max_uses": 10}, &made); err != nil {
		return err
	}
	if err := store.Write(join, []byte(made.Token), 0o600); err != nil {
		return err
	}
	if err := os.Chown(join, EngineUser, EngineUser); err != nil {
		return err
	}
	m.Placed()
	return nil
}

func hash(f api.DnsFilter, own []string) string {
	b, _ := json.Marshal(settings(f, own))
	return fmt.Sprintf("%x", sha256.Sum256(append(b, fmt.Sprint(model.Bool(f.AcceptTerms))...)))
}

func (m *Manager) remember(settings, digest string) error {
	return store.WriteJSON(m.path("applied.json"), applied{Settings: settings, Digest: digest})
}

// sync makes the filter and the configuration agree. If only the filter
// changed, the configuration follows. Otherwise the configuration counts.
// screens says that user just changed something in the screens.
// The caller holds work.
func (m *Manager) sync(ctx context.Context, now current, user string, terms, screens bool) error {
	f := m.settings()
	if f == nil {
		return nil
	}
	var last applied
	if err := store.ReadJSON(m.path("applied.json"), &last); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("the settings of the DNS filter are sent again", "error", err)
	}
	mine := hash(*f, *m.own.Load())
	if last.Settings == mine && last.Digest == now.Digest {
		if !m.early.IsZero() && time.Now().After(m.early) {
			return m.push(ctx, *f, now)
		}
		m.mu.Lock()
		m.settled = true
		m.mu.Unlock()
		return nil
	}
	// If the filter does not know us, it started again from nothing, which
	// nobody wanted to save.
	if last.Settings == mine && !screens && !now.Config.ours() {
		slog.Warn("the DNS filter lost its settings, so it gets them again")
	} else if last.Settings == mine {
		err := m.take(ctx, now, user, terms)
		var problems engine.Problems
		switch {
		case errors.Is(err, engine.ErrPending):
			return errors.New("a change in the screens of the filter waits until the commit is confirmed")
		case errors.As(err, &problems):
			slog.Error("a change in the DNS filter is undone, because the configuration cannot have it", "error", err)
			return errors.Join(undone{problems}, m.push(ctx, *f, now))
		case !errors.Is(err, engine.ErrNoChanges):
			return err
		}
	}
	if m.refused == mine+now.Digest && time.Now().Before(m.retry) {
		return errors.New(m.problem())
	}
	return m.push(ctx, *f, now)
}

func (m *Manager) problem() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.err
}

// push gives the filter the settings of f, unless it changed after digest.
func (m *Manager) push(ctx context.Context, f api.DnsFilter, now current) error {
	var done struct {
		Digest string `json:"digest"`
	}
	own := *m.own.Load()
	sent := hash(f, own)
	config, digest := settings(f, own), now.Digest
	if now.Config.Zones == nil { // an older Nexora, which would refuse them
		config.Keys, config.Anchors, config.Negative, config.Rpz, config.Catalogs, config.Zones, config.Odoh = nil, nil, nil, nil, nil, nil, nil
	}
	err := m.call(ctx, http.MethodPut, "/dns-config", map[string]any{"config": config, "if_digest": digest, "acknowledge_license": model.Bool(f.AcceptTerms)}, &done)
	var no *refusal
	if errors.As(err, &no) && no.code < 500 && no.Code != "config_changed" && no.code != http.StatusUnauthorized {
		m.refused, m.retry = sent+digest, time.Now().Add(again)
		return fmt.Errorf("the filter does not take the settings: %w", err)
	}
	if err != nil {
		return err
	}
	m.refused = ""
	// A view of a zone cannot be served right after the filter started from
	// nothing, so it is asked for again later.
	m.early = time.Time{}
	if wantsViews(f) {
		if after, err := m.read(ctx); err == nil && staged(f, after.Config) {
			m.early = time.Now().Add(time.Minute)
		}
	}
	if err := m.remember(sent, done.Digest); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settled = m.config != nil && hash(*m.config, *m.own.Load()) == sent
	return nil
}

// take commits the settings that the filter has now. terms says that the user
// accepted the terms of a list.
func (m *Manager) take(ctx context.Context, now current, user string, terms bool) error {
	change := func(c model.Config, f api.DnsFilter) api.DnsFilter {
		f = adopt(f, m.without(now.Config, withoutLists(c, f)))
		if terms {
			f.AcceptTerms = model.Ptr(true)
		}
		return f
	}
	err := m.Change(ctx, user, "Changed in the screens of the DNS filter", func(c *model.Config) error {
		f := api.DnsFilter{}
		if c.DnsFilter != nil {
			f = *c.DnsFilter
		}
		old := f
		f = change(*c, f)
		keepNames(*c, f.Groups, old.Groups)
		keepLists(*c, &f, old)
		c.DnsFilter = &f
		return nil
	})
	if err != nil {
		return err
	}
	// What the configuration cannot have, such as other DNS servers, goes back.
	f := m.settings()
	if f == nil {
		return nil
	}
	return m.push(ctx, *f, now)
}

// undone is a change that the configuration cannot have.
type undone struct{ engine.Problems }

func (u undone) Error() string { return "this cannot be saved: " + u.Problems[0].Message }
