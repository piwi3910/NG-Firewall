package decoy

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	keepHits = 30 * 24 * time.Hour
	// Forgotten hits stay for a while, so that the other member of a cluster hears of it.
	keepForgotten = 24 * time.Hour
	// Somebody who tries a list of names must not fill the disk.
	maxHits  = 5000
	maxTried = 20
	saveEach = 5 * time.Second
	// Within this time, a sender that comes again is no reason to fill the objects again.
	fresh = time.Minute
)

// ErrNotFound is returned for a sender that is not on record.
var ErrNotFound = errors.New("this sender did not connect to the honeypot")

// Place is where a sender is.
type Place struct{ Interface, MAC string }

// Hit is what one sender did at one port of one decoy.
type Hit struct {
	From      netip.Addr `json:"from"`
	MAC       string     `json:"mac,omitempty"`
	Interface string     `json:"interface,omitempty"`
	Decoy     netip.Addr `json:"decoy"`
	Port      int        `json:"port"`
	Tried     []string   `json:"tried,omitempty"`
	First     time.Time  `json:"first"`
	Last      time.Time  `json:"last"`
	Count     int        `json:"count"`
	Forgotten bool       `json:"forgotten,omitempty"`
	Changed   time.Time  `json:"changed"`
}

func (h Hit) id() string {
	return h.From.String() + " " + h.Decoy.String() + " " + strconv.Itoa(h.Port)
}

// sender is the same for a device with another address.
func (h Hit) sender() string { return cmp.Or(h.MAC, h.From.String()) }

// State has the hits by who and where. The members of a cluster share it.
type State map[string]Hit

func (s State) purge(now time.Time) {
	maps.DeleteFunc(s, func(_ string, h Hit) bool {
		return now.Sub(h.Last) > keepHits || h.Forgotten && now.Sub(h.Changed) > keepForgotten
	})
}

// Keep reads the hits from dir, and keeps them there.
func (m *Manager) Keep(dir string) {
	m.file = filepath.Join(dir, "honeypot.json")
	s := State{}
	if err := store.ReadJSON(m.file, &s); err == nil && s != nil {
		m.hits = s
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("earlier connections to the honeypot are forgotten", "error", err)
	}
}

// Save writes the hits down if there are new ones.
func (m *Manager) Save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.dirty || m.file == "" {
		return
	}
	m.hits.purge(time.Now())
	if err := store.WriteJSON(m.file, m.hits); err != nil {
		slog.Error("connections to the honeypot are only kept until the next restart", "error", err)
		return
	}
	m.dirty = false
}

// connected writes a connection down, and returns what finds it again. known
// means that this sender was at this port before.
func (m *Manager) connected(h Hit) (id string, known bool) {
	id = h.id()
	m.mu.Lock()
	old, ok := m.hits[id]
	known = ok && !old.Forgotten
	lately := false
	for _, x := range m.hits {
		if !x.Forgotten && x.From == h.From && x.MAC == h.MAC && h.Last.Sub(x.Last) < fresh {
			lately = true
			break
		}
	}
	if known {
		h.First, h.Count, h.Tried = old.First, old.Count, old.Tried
		h.MAC, h.Interface = cmp.Or(h.MAC, old.MAC), cmp.Or(h.Interface, old.Interface)
	} else if !ok && len(m.hits) >= maxHits {
		oldest := ""
		for k, x := range m.hits {
			if oldest == "" || x.Last.Before(m.hits[oldest].Last) {
				oldest = k
			}
		}
		delete(m.hits, oldest)
	}
	h.Count++
	h.Changed = h.Last
	m.hits[id], m.dirty = h, true
	m.mu.Unlock()
	if !lately {
		m.Fresh()
	}
	return id, known
}

// tried adds what a sender did, and reports whether that is new.
func (m *Manager) tried(id string, what []string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.hits[id]
	if !ok || h.Forgotten {
		return false
	}
	news := false
	h.Tried = slices.Clone(h.Tried)
	for _, x := range what {
		if len(h.Tried) < maxTried && !slices.Contains(h.Tried, x) {
			h.Tried, news = append(h.Tried, x), true
		}
	}
	if news {
		h.Changed = time.Now().UTC()
		m.hits[id], m.dirty = h, true
	}
	return news
}

// Status lists the senders, the latest first.
func (m *Manager) Status() api.HoneypotStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := api.HoneypotStatus{Enabled: m.on, Answers: m.answers, Senders: []api.HoneypotSender{}}
	by := map[string][]Hit{}
	now := time.Now()
	for _, h := range m.hits {
		if !h.Forgotten && now.Sub(h.Last) <= keepHits {
			by[h.sender()] = append(by[h.sender()], h)
		}
	}
	for _, hs := range by {
		slices.SortFunc(hs, func(a, b Hit) int { return cmp.Or(b.Last.Compare(a.Last), strings.Compare(a.id(), b.id())) })
		s := api.HoneypotSender{Address: hs[0].From.String(), First: hs[0].First, Last: hs[0].Last}
		if hs[0].MAC != "" {
			s.Mac = &hs[0].MAC
		}
		if hs[0].Interface != "" {
			s.Interface = &hs[0].Interface
		}
		for _, h := range hs {
			s.Count += h.Count
			if h.First.Before(s.First) {
				s.First = h.First
			}
			s.Hits = append(s.Hits, api.HoneypotHit{Address: h.From.String(), Decoy: h.Decoy.String(), Port: h.Port, Service: model.DecoyTitle(h.Port),
				First: h.First, Last: h.Last, Count: h.Count, Tried: slices.Concat([]string{}, h.Tried)})
		}
		out.Senders = append(out.Senders, s)
	}
	slices.SortFunc(out.Senders, func(a, b api.HoneypotSender) int {
		return cmp.Or(b.Last.Compare(a.Last), strings.Compare(a.Address, b.Address))
	})
	return out
}

// Forget removes a sender, by one of its addresses or its hardware address.
func (m *Manager) Forget(sender string) error {
	if mac, err := net.ParseMAC(sender); err == nil {
		sender = mac.String()
	} else if a, err := netip.ParseAddr(sender); err == nil {
		sender = a.Unmap().String()
	}
	m.mu.Lock()
	who := map[string]bool{}
	for _, h := range m.hits {
		if !h.Forgotten && (h.MAC == sender || h.From.String() == sender) {
			who[h.sender()] = true
		}
	}
	for k, h := range m.hits {
		if who[h.sender()] {
			h.Forgotten, h.Changed = true, time.Now().UTC()
			m.hits[k], m.dirty = h, true
		}
	}
	m.mu.Unlock()
	if len(who) == 0 {
		return ErrNotFound
	}
	m.Save()
	m.Fresh()
	return nil
}

// Senders lists the addresses that those who connected in the last time have
// now. A device is known by its hardware address, so another address, also an
// IPv6 one, does not help it, and who gets its old one is not taken for it.
func (m *Manager) Senders(ctx context.Context, long time.Duration) []netip.Addr {
	m.mu.Lock()
	var hits []Hit
	devices := false
	for _, h := range m.hits {
		if !h.Forgotten && time.Since(h.Last) < long {
			hits = append(hits, h)
			devices = devices || h.MAC != ""
		}
	}
	m.mu.Unlock()
	owner := map[netip.Addr]string{}
	if devices {
		now, err := m.Neighbours(ctx)
		if err != nil {
			slog.Warn("cannot look for devices that connected to the honeypot", "error", err)
		}
		owner = now
	}
	var out []netip.Addr
	for _, h := range hits {
		if h.MAC == "" {
			out = append(out, h.From)
			continue
		}
		if mac, ok := owner[h.From]; !ok || mac == h.MAC {
			out = append(out, h.From)
		}
		for a, mac := range owner {
			if mac == h.MAC && !a.IsLinkLocalUnicast() {
				out = append(out, a)
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// Digest tells whether two members know the same.
func (m *Manager) Digest() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, _ := json.Marshal(m.hits)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Export returns everything for the other member of a cluster.
func (m *Manager) Export() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.hits)
}

// Import takes over what the other member knows better.
func (m *Manager) Import(s State) {
	s = maps.Clone(s)
	s.purge(time.Now())
	m.mu.Lock()
	changed := false
	for k, h := range s {
		if mine, ok := m.hits[k]; h.From.IsValid() && (!ok && len(m.hits) < maxHits || ok && h.Changed.After(mine.Changed)) {
			m.hits[k], m.dirty, changed = h, true, true
		}
	}
	m.mu.Unlock()
	if changed {
		m.Fresh()
	}
}
