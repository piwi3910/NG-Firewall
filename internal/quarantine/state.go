package quarantine

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"maps"
	"net/netip"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// Records that are over stay for a while, so that the other member of a
	// cluster hears of the end. Those of devices are also their history.
	keepOver    = 24 * time.Hour
	keepHistory = 90 * 24 * time.Hour
	maxPast     = 19 // earlier times of a device
	// calm is how long nothing puts a device back that a person released.
	calm = time.Hour
	// After somebody declined, nothing asks again for so long.
	calmDeclined = 24 * time.Hour
	// patience is how long a request for approval waits.
	patience = 24 * time.Hour

	maxDevices = 10000
)

// Device is a device in quarantine. ID is its hardware address, or its address
// when it is behind another router.
type Device struct {
	ID        string     `json:"id"`
	MAC       string     `json:"mac,omitempty"`
	Addr      netip.Addr `json:"addr,omitzero"` // the one it was found with
	Interface string     `json:"interface,omitempty"`
	// Blocked is a sender on the internet instead of a device.
	Blocked  netip.Prefix `json:"blocked,omitzero"`
	Reason   string       `json:"reason"`
	Text     string       `json:"text"`
	By       string       `json:"by,omitempty"`
	Since    time.Time    `json:"since"`
	Until    time.Time    `json:"until"`
	Released bool         `json:"released,omitempty"`
	Changed  time.Time    `json:"changed"`

	Rule    string               `json:"rule,omitempty"`
	Action  api.QuarantineAction `json:"action,omitempty"` // empty means isolate
	Minutes int                  `json:"minutes,omitempty"`
	EndedBy string               `json:"endedBy,omitempty"`
	// Waiting means that somebody has to approve it until then. Released is set
	// as well, so that nothing cuts the device off.
	Waiting bool `json:"waiting,omitempty"`
	// Past has the earlier times, the latest first.
	Past []Device `json:"past,omitempty"`
}

// in reports whether the device is cut off.
func (d Device) in(now time.Time) bool { return now.Before(d.Until) && !d.Released }

// asks reports whether somebody has to approve it.
func (d Device) asks(now time.Time) bool {
	return d.Waiting && d.EndedBy == "" && now.Before(d.Until)
}

func (d Device) level() api.QuarantineAction { return cmp.Or(d.Action, api.QuarantineActionIsolate) }

// earlier returns what goes into the history when a new time begins.
func (d Device) earlier() []Device {
	past := d.Past
	d.Past = nil
	out := append([]Device{d}, past...)
	return out[:min(len(out), maxPast)]
}

// repeats counts how often rules put the device there in the last 30 days and
// nobody called it a mistake.
func (d Device) repeats(now time.Time) int {
	n := 0
	for _, x := range d.earlier() {
		if x.Reason != "" && x.Reason != Manual && !x.Released && now.Sub(x.Since) < 30*24*time.Hour {
			n++
		}
	}
	return n
}

// State has the devices by ID. The members of a cluster share it.
type State map[string]Device

func (s State) purge(now time.Time) {
	maps.DeleteFunc(s, func(_ string, d Device) bool {
		keep := keepHistory
		if d.Blocked.IsValid() {
			keep = keepOver
		}
		return d.Until.Before(now.Add(-keep))
	})
}

// merge takes over what is newer in o, and reports whether anything was.
func (s State) merge(o State) bool {
	changed := false
	for k, d := range o {
		if mine, ok := s[k]; !ok || d.Changed.After(mine.Changed) {
			s[k] = d
			changed = true
		}
	}
	return changed
}

// save needs m.mu.
func (m *Manager) save() {
	m.state.purge(time.Now())
	if err := store.WriteJSON(m.file, m.state); err != nil {
		slog.Error("devices in quarantine are only kept until the next restart", "error", err)
	}
}

// Digest tells whether two members know the same.
func (m *Manager) Digest() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, _ := json.Marshal(m.state)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Export returns everything for the other member of a cluster.
func (m *Manager) Export() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.state)
}

// Import takes over what the other member knows better.
func (m *Manager) Import(s State) {
	s = maps.Clone(s)
	s.purge(time.Now())
	m.mu.Lock()
	changed := len(s) > 0 && m.state.merge(s)
	if changed {
		m.save()
	}
	m.mu.Unlock()
	if changed {
		m.poke()
	}
}
