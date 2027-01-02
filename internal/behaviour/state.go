package behaviour

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/report"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// New keeps what it learns in dir.
func New(dir string) *Manager {
	return &Manager{file: filepath.Join(dir, "behaviour.json"), now: time.Now, state: newState(), contacts: map[string]*contacts{}}
}

// Follow takes the configuration, and what is known about the network. While
// the feature is off nothing stays in memory.
func (m *Manager) Follow(c model.Config, inside []string, excepted func(device string, a netip.Addr) bool, past *report.Store) {
	b, on := model.Behaviour(c)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.c, m.inside, m.excepted = b, inside, excepted
	switch {
	case !on && m.on:
		m.save()
		m.on, m.state, m.contacts, m.all, m.shared = false, newState(), map[string]*contacts{}, 0, nil
	case on && !m.on:
		m.load()
		m.on = true
		if !m.state.Seeded && past != nil {
			m.seed(past)
			m.state.Seeded = true
		}
		m.save()
	case on && m.now().Sub(m.saved) > saveEvery:
		m.save()
	}
}

func (m *Manager) load() {
	s := newState()
	if err := store.ReadJSON(m.file, &s); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Error("what devices usually do is forgotten", "error", err)
		}
		s = newState()
	}
	m.state = s.whole()
}

// whole fills in what a damaged file lacks.
func (s State) whole() State {
	if s.Devices == nil {
		s.Devices = map[string]*Profile{}
	}
	if s.Findings == nil {
		s.Findings = map[string]*Finding{}
	}
	maps.DeleteFunc(s.Findings, func(_ string, f *Finding) bool { return f == nil })
	maps.DeleteFunc(s.Devices, func(_ string, p *Profile) bool { return p == nil })
	for _, p := range s.Devices {
		p.Days = slices.DeleteFunc(p.Days, func(d *Day) bool { return d == nil })
		if p.Countries == nil {
			p.Countries = map[string]*Country{}
		}
		maps.DeleteFunc(p.Countries, func(_ string, c *Country) bool { return c == nil })
	}
	return s
}

// seed learns from the reports of the last month, so that a firewall that has
// them knows its devices at once.
func (m *Manager) seed(past *report.Store) {
	now := m.now()
	learn := func(at time.Time, k report.Key) *Profile {
		device := k[report.Device]
		if device == "" || device == report.Others || k[report.Direction] != "out" || k[report.Kind] != report.Connections || k[report.Action] != "allow" {
			return nil
		}
		// A device behind another router has its address for a name.
		a, _ := netip.ParseAddr(device)
		return m.profile(device, past.NameOf(device), a, at)
	}
	past.Each("month", now, func(at time.Time, k report.Key, c report.Count) {
		p := learn(at, k)
		if p == nil {
			return
		}
		p.day(dayOf(at)).Usual.Day += c.Sent
		if x := k[report.Country]; x != "" && x != report.Others && p.Countries[x] == nil {
			p.Countries[x] = &Country{First: at}
		}
	})
	hours := map[string]int64{}
	var hour time.Time
	past.Each("week", now, func(at time.Time, k report.Key, c report.Count) {
		if !at.Equal(hour) {
			clear(hours)
			hour = at
		}
		p := learn(at, k)
		if p == nil {
			return
		}
		hours[k[report.Device]] += c.Sent
		for _, d := range p.Days {
			if d.Day == dayOf(at) {
				d.Hour = max(d.Hour, hours[k[report.Device]])
			}
		}
	})
	for _, p := range m.state.Devices {
		// Before the last week the largest hour is not on record.
		for _, d := range p.Days {
			if d.Hour == 0 {
				d.Hour = d.Usual.Day / 8
			}
		}
	}
}

// save needs m.mu.
func (m *Manager) save() {
	now := m.now()
	m.saved = now
	maps.DeleteFunc(m.state.Devices, func(_ string, p *Profile) bool { return now.Sub(p.Last) > keepDevice })
	maps.DeleteFunc(m.state.Findings, func(_ string, f *Finding) bool { return now.Sub(f.Changed) > keepFinding })
	b, err := json.Marshal(m.state)
	if err == nil {
		m.shared = b
		err = store.Write(m.file, b, 0o600)
	}
	if err != nil {
		slog.Error("what devices usually do is only kept until the next restart", "error", err)
	}
}

// Save writes everything to disk.
func (m *Manager) Save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.on {
		m.save()
	}
}

// Digest tells whether two members know the same. It is empty while this one
// does not learn.
func (m *Manager) Digest() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		return ""
	}
	h := sha256.Sum256(m.shared)
	return hex.EncodeToString(h[:])
}

// Export returns what was saved last for the other member of a cluster.
func (m *Manager) Export() State {
	m.mu.Lock()
	b := m.shared
	m.mu.Unlock()
	s := newState()
	_ = json.Unmarshal(b, &s)
	return s
}

// Import takes over what the other member knows better.
func (m *Manager) Import(s State) {
	s = s.whole()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		return
	}
	changed := false
	for k, p := range s.Devices {
		if mine := m.state.Devices[k]; mine == nil || p.Last.After(mine.Last) {
			m.state.Devices[k], changed = p, true
		}
	}
	for k, f := range s.Findings {
		if mine := m.state.Findings[k]; mine == nil || f.Changed.After(mine.Changed) {
			m.state.Findings[k], changed = f, true
		}
	}
	if changed {
		m.save()
	}
}
