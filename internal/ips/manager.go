package ips

import (
	"bytes"
	"context"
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
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	maxDownload = 64 << 20
	retry       = 5 * time.Minute
	// tick is how often to look whether an engine still has to load new
	// signatures, or a source is due.
	tick = 10 * time.Second
	// maxCache limits what each engine keeps ready to use on the disk.
	maxCache = 1 << 30
)

// download is what is known about the file of a source.
type download struct {
	URL     string     `json:"url"`
	Updated *time.Time `json:"updated,omitempty"`
	Count   int        `json:"count"`
	next    time.Time
	err     string
}

// Manager keeps the signatures of the engines up to date. It does nothing
// while no policy inspects traffic.
type Manager struct {
	dir, run string
	client   *http.Client
	// Cache is where the engine for a mode keeps its prepared signatures.
	Cache func(mode string) string
	wake  chan struct{}

	mu       sync.Mutex
	settings api.Ips
	modes    []api.IpsMode
	sources  map[string]*download
	blocking map[api.IpsMode]int
	stale    map[api.IpsMode]bool // engines that have not loaded the latest file
	dirty    bool                 // the files have to be built again
	fault    string
	again    time.Time // when to try after a fault
}

// New creates a manager that keeps files in dir and finds the control sockets
// of the engines in run.
func New(dir, run string) *Manager {
	return &Manager{
		dir: dir, run: run, client: &http.Client{Timeout: 5 * time.Minute}, wake: make(chan struct{}, 1),
		sources: map[string]*download{}, blocking: map[api.IpsMode]int{}, stale: map[api.IpsMode]bool{},
	}
}

func (m *Manager) path(name string) string { return filepath.Join(m.dir, name) }

func (m *Manager) stateFile() string { return m.path("sources.json") }

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running takes over a configuration that came into force.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings, m.modes = model.IpsSettings(c), model.IpsModes(c)
	m.dirty = true
	m.poke()
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Update downloads all signatures again as soon as possible.
func (m *Manager) Update() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.modes) == 0 {
		return errors.New("no policy inspects traffic, so no signatures are needed")
	}
	for _, d := range m.sources {
		d.next = time.Time{}
	}
	m.poke()
	return nil
}

// Run works until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		slog.Error("signatures cannot be stored", "error", err)
	}
	m.mu.Lock()
	if err := store.ReadJSON(m.stateFile(), &m.sources); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("starting without the earlier signatures", "error", err)
	}
	for _, d := range m.sources {
		if d.Updated != nil {
			d.next = d.Updated.Add(time.Duration(*model.IpsSettings(model.Config{Ips: &m.settings}).UpdateHours) * time.Hour)
		}
	}
	m.mu.Unlock()
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		m.step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wake:
		}
	}
}

func (m *Manager) step(ctx context.Context) {
	m.mu.Lock()
	s, modes := m.settings, m.modes
	m.mu.Unlock()
	if len(modes) == 0 {
		return
	}
	// The engine starts without signatures rather than not at all.
	if _, err := os.Stat(m.path("classification.config")); err != nil {
		_ = store.Write(m.path("classification.config"), []byte(classes), 0o600)
	}
	for _, src := range *s.Sources {
		m.refresh(ctx, src, time.Duration(*s.UpdateHours)*time.Hour)
	}
	m.mu.Lock()
	dirty := m.dirty || m.fault != "" && time.Now().After(m.again)
	m.dirty = false
	m.mu.Unlock()
	if dirty {
		err := m.write(s, modes)
		debug.FreeOSMemory() // building takes much more than keeping
		m.mu.Lock()
		m.fault = ""
		if err != nil {
			m.fault, m.again = err.Error(), time.Now().Add(retry)
			slog.Error("signatures cannot be used", "error", err)
		}
		m.mu.Unlock()
	}
	for _, mode := range modes {
		if m.Cache != nil {
			trim(m.Cache(string(mode)), maxCache)
		}
		m.mu.Lock()
		stale := m.stale[mode]
		m.mu.Unlock()
		if !stale {
			continue
		}
		if _, err := m.command(ctx, mode, "reload-rules", 10*time.Minute); err != nil {
			slog.Debug("engine has not loaded the new signatures yet", "mode", mode, "error", err)
			continue
		}
		slog.Info("signatures loaded", "mode", mode)
		m.mu.Lock()
		m.stale[mode] = false
		m.mu.Unlock()
	}
}

// trim removes the oldest files in dir until the rest is at most limit bytes.
// The engine removes old files itself, but only by their age.
func trim(dir string, limit int64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var files []fs.FileInfo
	var total int64
	for _, e := range entries {
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() {
			files = append(files, i)
			total += i.Size()
		}
	}
	if total <= limit {
		return
	}
	slices.SortFunc(files, func(a, b fs.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, f := range files {
		if total <= limit {
			break
		}
		if os.Remove(filepath.Join(dir, f.Name())) == nil {
			total -= f.Size()
		}
	}
}

// refresh downloads a source when it is due.
func (m *Manager) refresh(ctx context.Context, src api.IpsSource, every time.Duration) {
	m.mu.Lock()
	d := m.sources[src.Name]
	if d == nil || d.URL != src.Url {
		d = &download{URL: src.Url}
		m.sources[src.Name] = d
	}
	// The time between downloads can have become shorter.
	due := !time.Now().Before(d.next) || d.err == "" && d.Updated != nil && time.Since(*d.Updated) >= every
	m.mu.Unlock()
	if !due {
		return
	}
	b, err := m.fetch(ctx, src.Url)
	if err == nil {
		// Read it once, so a bad file does not replace a good one.
		n := 0
		err = sourceFile(b, func(_ string, r io.Reader) error {
			return scan(r, func(l string) {
				if _, ok := parseRule(l, nil); ok {
					n++
				}
			})
		})
		if err == nil && n == 0 {
			err = errors.New("the file has no signatures")
		}
	}
	file := m.path("source-" + src.Name)
	if err == nil {
		if old, _ := os.ReadFile(file); d.Updated == nil || !bytes.Equal(old, b) {
			if err = store.Write(file, b, 0o600); err == nil {
				m.mu.Lock()
				m.dirty = true
				m.mu.Unlock()
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		if d.err == "" {
			events.Publish("signatures-fault", src.Name, "New signatures cannot be downloaded: "+err.Error())
		}
		d.err, d.next = err.Error(), time.Now().Add(retry)
		return
	}
	if d.err != "" {
		events.Publish("signatures-over", src.Name, "New signatures of "+src.Name+" can be downloaded again")
	}
	now := time.Now()
	d.err, d.Updated, d.next = "", &now, now.Add(every)
	if err := store.WriteJSON(m.stateFile(), m.sources); err != nil {
		slog.Error("signatures cannot be stored", "error", err)
	}
}

func (m *Manager) fetch(ctx context.Context, url string) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err == nil && len(b) > maxDownload {
		err = errors.New("the file is too large")
	}
	return b, err
}

// write makes the files that the engines read.
func (m *Manager) write(s api.Ips, modes []api.IpsMode) error {
	b, err := build(s, modes, func(name string) ([]byte, error) {
		m.mu.Lock()
		d := m.sources[name]
		have := d != nil && d.Updated != nil
		m.mu.Unlock()
		if !have {
			return nil, nil
		}
		return os.ReadFile(m.path("source-" + name))
	})
	if err != nil {
		return err
	}
	changed, err := replace(m.path("classification.config"), []byte(b.classes))
	if err != nil {
		return err
	}
	for _, mode := range modes {
		own, err := replace(m.path(string(mode)+".rules"), b.rules[mode].Bytes())
		if err != nil {
			return err
		}
		m.mu.Lock()
		m.stale[mode] = m.stale[mode] || changed || own
		m.mu.Unlock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blocking = b.blocking
	for name, n := range b.count {
		m.sources[name].Count = n
	}
	return store.WriteJSON(m.stateFile(), m.sources)
}

func replace(path string, b []byte) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		return false, nil
	}
	return true, store.Write(path, b, 0o600)
}

// command asks a running engine to do something.
func (m *Manager) command(ctx context.Context, mode api.IpsMode, name string, limit time.Duration) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	c, err := new(net.Dialer).DialContext(ctx, "unix", filepath.Join(m.run, string(mode)+".control"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	_ = c.SetDeadline(deadline)
	in := json.NewDecoder(c)
	var answer struct {
		Return  string          `json:"return"`
		Message json.RawMessage `json:"message"`
	}
	for _, q := range []map[string]string{{"version": "0.2"}, {"command": name}} {
		if err := json.NewEncoder(c).Encode(q); err != nil {
			return nil, err
		}
		if err := in.Decode(&answer); err != nil {
			return nil, err
		}
		if answer.Return != "OK" {
			return nil, fmt.Errorf("the engine refused %s: %s", name, answer.Message)
		}
	}
	return answer.Message, nil
}

// Fault says why the signatures cannot be used, or is empty.
func (m *Manager) Fault() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fault
}

// Ready reports whether every engine inspects traffic.
func (m *Manager) Ready(ctx context.Context) (bool, error) {
	if f := m.Fault(); f != "" {
		return false, errors.New(f)
	}
	m.mu.Lock()
	modes := m.modes
	m.mu.Unlock()
	for _, mode := range modes {
		if _, err := m.command(ctx, mode, "uptime", 2*time.Second); err != nil {
			return false, nil
		}
	}
	return true, nil
}

// Status asks the engines how they are.
func (m *Manager) Status(ctx context.Context) api.IpsStatus {
	m.mu.Lock()
	out := api.IpsStatus{Engines: []api.IpsEngine{}, Sources: []api.IpsSourceStatus{}}
	modes := m.modes
	if len(modes) > 0 {
		for _, src := range *m.settings.Sources {
			st := api.IpsSourceStatus{Name: src.Name}
			if d := m.sources[src.Name]; d != nil && d.URL == src.Url {
				st.Signatures, st.Updated = d.Count, d.Updated
				if d.err != "" {
					st.Error = &d.err
				}
			}
			out.Sources = append(out.Sources, st)
		}
	}
	for _, mode := range modes {
		out.Engines = append(out.Engines, api.IpsEngine{Mode: mode, Blocking: m.blocking[mode]})
	}
	m.mu.Unlock()
	for i := range out.Engines {
		e := &out.Engines[i]
		b, err := m.command(ctx, e.Mode, "ruleset-stats", 2*time.Second)
		if err != nil {
			e.Blocking = 0
			continue
		}
		e.Running = true
		var stats []struct {
			Loaded int `json:"rules_loaded"`
			Failed int `json:"rules_failed"`
		}
		if json.Unmarshal(b, &stats) == nil && len(stats) > 0 {
			e.Signatures = stats[0].Loaded
			if stats[0].Failed > 0 {
				e.Failed = &stats[0].Failed
			}
		}
		if e.Signatures == 0 {
			e.Blocking = 0
		}
	}
	return out
}
