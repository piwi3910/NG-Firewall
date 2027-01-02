// Package identity knows which user is behind an address, so that policies
// can name users and groups.
package identity

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"slices"
	"sync"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Entry says that a user is behind an address.
type Entry struct {
	Addr netip.Addr
	User string
	// Groups are the groups of a user who is not in the configuration.
	Groups []string
}

// Known is an entry together with where it came from.
type Known struct {
	Entry
	Source string
}

// Manager collects entries from several sources, such as sign-ins and the VPN.
// Devices in the configuration are added when resolving.
type Manager struct {
	mu       sync.Mutex
	sources  map[string][]Entry
	onChange func()
	file     string
}

// New returns an empty manager. onChange runs after entries changed.
func New(onChange func()) *Manager {
	return &Manager{sources: map[string][]Entry{}, onChange: onChange}
}

// Keep stores the entries in a file, and begins with those in it. Then policies
// for users go on while the control service starts again, until each source has
// said what it knows. The file belongs in a directory that the machine empties
// when it starts.
func (m *Manager) Keep(file string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.file = file
	if err := store.ReadJSON(file, &m.sources); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("the list of users and their addresses is unreadable", "error", err)
	}
	if m.sources == nil {
		m.sources = map[string][]Entry{}
	}
}

// Set replaces all entries of one source.
func (m *Manager) Set(source string, entries []Entry) {
	next := slices.Clone(entries)
	for i := range next {
		next[i].Addr = next[i].Addr.Unmap().WithZone("")
	}
	slices.SortFunc(next, func(a, b Entry) int { return a.Addr.Compare(b.Addr) })
	m.mu.Lock()
	same := slices.EqualFunc(m.sources[source], next, func(a, b Entry) bool {
		return a.Addr == b.Addr && a.User == b.User && slices.Equal(a.Groups, b.Groups)
	})
	m.sources[source] = next
	if !same && m.file != "" {
		if err := store.WriteJSON(m.file, m.sources); err != nil {
			slog.Error("the list of users and their addresses is not saved", "error", err)
		}
	}
	m.mu.Unlock()
	if !same {
		m.onChange()
	}
}

// All lists every entry, with the addresses of configured devices.
func (m *Manager) All(c model.Config) []Known {
	var out []Known
	for _, d := range c.Devices {
		for _, a := range model.List(d.Addresses) {
			if ip, err := netip.ParseAddr(a); err == nil && model.Str(d.User) != "" {
				out = append(out, Known{Entry{Addr: ip, User: *d.User}, "device"})
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for source, es := range m.sources {
		for _, e := range es {
			out = append(out, Known{e, source})
		}
	}
	slices.SortStableFunc(out, func(a, b Known) int { return a.Addr.Compare(b.Addr) })
	return out
}

// Resolve returns the addresses that the users and groups of a policy have.
func (m *Manager) Resolve(c model.Config, p api.Policy) []ipset.Range {
	return m.Addresses(c, model.List(p.Users))
}

// Addresses returns the addresses that users and groups have now.
func (m *Manager) Addresses(c model.Config, names []string) []ipset.Range {
	if len(names) == 0 {
		return nil
	}
	var out []ipset.Range
	for _, e := range m.All(c) {
		if Matches(c, names, e.User, e.Groups) {
			out = append(out, ipset.Range{From: e.Addr, To: e.Addr})
		}
	}
	return ipset.Merge(out)
}

// Matches reports whether a user is named in names, directly or by a group.
func Matches(c model.Config, names []string, user string, groups []string) bool {
	return model.IsAnyOf(c, names, user, groups)
}
