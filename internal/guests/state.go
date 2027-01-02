package guests

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// Records that are over stay for a while, so that the other member of a
	// cluster hears of the end, and a guest can be told why a voucher fails.
	keepOver = 7 * 24 * time.Hour

	maxDevices  = 10000
	maxVouchers = 5000
	maxAtOnce   = 500

	// Letters and digits that nobody mixes up when typing from paper.
	alphabet   = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	codeLength = 10
)

var (
	// ErrNotFound is returned for a device or voucher that does not exist.
	ErrNotFound = errors.New("there is no such guest device or voucher")
	// ErrFull is returned when there are too many devices or vouchers.
	ErrFull = errors.New("there are too many of them already. Try again later, or delete some vouchers")

	errCode = errors.New("this code is not correct. Check it and try again")
	errOver = errors.New("the time of this code is over")
	errUsed = errors.New("this code is in use on as many devices as it allows")
)

// Device is a guest device that signed in.
type Device struct {
	MAC     string                 `json:"mac"`
	Method  api.GuestAccessMethods `json:"method"`
	User    string                 `json:"user,omitempty"`
	Groups  []string               `json:"groups,omitempty"`
	Voucher string                 `json:"voucher,omitempty"`
	Since   time.Time              `json:"since"`
	Until   time.Time              `json:"until"`
	Changed time.Time              `json:"changed"`
}

// Voucher is a code that lets devices in for a time.
type Voucher struct {
	Code        string     `json:"code"`
	Description string     `json:"description,omitempty"`
	Hours       int        `json:"hours"`
	Devices     int        `json:"devices"`
	Created     time.Time  `json:"created"`
	CreatedBy   string     `json:"createdBy"`
	UseBefore   time.Time  `json:"useBefore"`
	First       *time.Time `json:"first,omitempty"`
	MACs        []string   `json:"macs,omitempty"`
	Deleted     bool       `json:"deleted,omitempty"`
	Changed     time.Time  `json:"changed"`
}

// end is when a voucher stops to work.
func (v Voucher) end() time.Time {
	if v.First == nil {
		return v.UseBefore
	}
	return v.First.Add(time.Duration(v.Hours) * time.Hour)
}

// State is all that is known about guests. The members of a cluster share it.
type State struct {
	Devices  map[string]Device  `json:"devices"`
	Vouchers map[string]Voucher `json:"vouchers"`
}

func newState() State { return State{map[string]Device{}, map[string]Voucher{}} }

// purge forgets what is long over.
func (s State) purge(now time.Time) {
	old := now.Add(-keepOver)
	maps.DeleteFunc(s.Devices, func(_ string, d Device) bool { return d.Until.Before(old) })
	maps.DeleteFunc(s.Vouchers, func(_ string, v Voucher) bool {
		return v.end().Before(old) || v.Deleted && v.Changed.Before(old)
	})
}

// merge takes over what is newer in o, and reports whether anything was.
func (s State) merge(o State) bool {
	changed := false
	for k, d := range o.Devices {
		if mine, ok := s.Devices[k]; !ok || d.Changed.After(mine.Changed) {
			s.Devices[k] = d
			changed = true
		}
	}
	for k, v := range o.Vouchers {
		mine, ok := s.Vouchers[k]
		if !ok {
			s.Vouchers[k] = v
			changed = true
			continue
		}
		next := mine
		if v.Changed.After(mine.Changed) {
			next = v
		}
		// Two devices may have used it on two members at the same time.
		next.Deleted = mine.Deleted || v.Deleted
		next.MACs = slices.Compact(slices.Sorted(slices.Values(slices.Concat(mine.MACs, v.MACs))))
		for _, f := range []*time.Time{mine.First, v.First} {
			if f != nil && (next.First == nil || f.Before(*next.First)) {
				next.First = f
			}
		}
		if digest(next) != digest(mine) {
			s.Vouchers[k] = next
			changed = true
		}
	}
	return changed
}

func digest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (s State) clone() State { return State{maps.Clone(s.Devices), maps.Clone(s.Vouchers)} }

// save needs m.mu.
func (m *Manager) save() {
	m.state.purge(time.Now())
	if err := store.WriteJSON(m.file, m.state); err != nil {
		slog.Error("guests are only kept until the next restart", "error", err)
	}
}

// Digest tells whether two members know the same.
func (m *Manager) Digest() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return digest(m.state)
}

// Export returns everything for the other member of a cluster.
func (m *Manager) Export() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state.clone()
}

// Import takes over what the other member knows better.
func (m *Manager) Import(s State) {
	s = s.clone()
	s.purge(time.Now())
	m.mu.Lock()
	changed := m.state.merge(s)
	if changed {
		m.save()
	}
	m.mu.Unlock()
	if changed {
		m.poke()
	}
}

// ---- vouchers ----

func newCode() string {
	b := make([]byte, codeLength)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b[:codeLength/2]) + "-" + string(b[codeLength/2:])
}

// plain brings a code that somebody typed into the form in which it is kept.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(alphabet, r) {
			return r
		}
		return -1
	}, strings.ToUpper(s))
	if len(s) != codeLength {
		return ""
	}
	return s[:codeLength/2] + "-" + s[codeLength/2:]
}

// last names a voucher without giving it away.
func last(code string) string {
	_, l, _ := strings.Cut(code, "-")
	return l
}

func (v Voucher) status(now time.Time) api.Voucher {
	out := api.Voucher{Code: v.Code, Hours: v.Hours, Devices: v.Devices, Used: len(v.MACs), Created: v.Created, CreatedBy: v.CreatedBy, UseBefore: v.UseBefore, State: api.VoucherStateUnused}
	if v.Description != "" {
		out.Description = &v.Description
	}
	if v.First != nil {
		end := v.end()
		out.State, out.Until = api.VoucherStateUsed, &end
	}
	if !now.Before(v.end()) {
		out.State = api.VoucherStateOver
	}
	return out
}

// Vouchers lists the vouchers, the latest first.
func (m *Manager) Vouchers() []api.Voucher {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.Voucher{}
	for _, v := range m.state.Vouchers {
		if !v.Deleted {
			out = append(out, v.status(time.Now()))
		}
	}
	slices.SortFunc(out, func(a, b api.Voucher) int {
		return cmp.Or(b.Created.Compare(a.Created), cmp.Compare(a.Code, b.Code))
	})
	return out
}

// Add makes count vouchers like v. The caller has checked the numbers.
func (m *Manager) Add(v Voucher, count int, unused time.Duration) ([]api.Voucher, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.state.Vouchers)+count > maxVouchers {
		return nil, ErrFull
	}
	now := time.Now().UTC().Truncate(time.Second)
	v.Created, v.Changed, v.UseBefore = now, time.Now().UTC(), now.Add(unused)
	out := []api.Voucher{}
	for len(out) < count {
		v.Code = newCode()
		if _, taken := m.state.Vouchers[v.Code]; taken {
			continue
		}
		m.state.Vouchers[v.Code] = v
		out = append(out, v.status(now))
	}
	m.save()
	return out, nil
}

// Delete takes a voucher back. Devices that came in with it are out.
func (m *Manager) Delete(code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.state.Vouchers[plain(code)]
	if !ok || v.Deleted {
		return ErrNotFound
	}
	v.Deleted, v.Changed = true, time.Now().UTC()
	m.state.Vouchers[v.Code] = v
	m.save()
	m.poke()
	return nil
}

// redeem lets a device use a voucher, and returns until when. It needs m.mu.
func (m *Manager) redeem(code, mac string, now time.Time) (Voucher, error) {
	v, ok := m.state.Vouchers[plain(code)]
	switch {
	case !ok || v.Deleted:
		return v, errCode
	case !now.Before(v.end()):
		return v, errOver
	case slices.Contains(v.MACs, mac):
		return v, nil
	case len(v.MACs) >= v.Devices:
		return v, errUsed
	}
	if v.First == nil {
		v.First = &now
	}
	v.MACs = slices.Sorted(slices.Values(append(slices.Clone(v.MACs), mac)))
	v.Changed = now
	m.state.Vouchers[v.Code] = v
	return v, nil
}
