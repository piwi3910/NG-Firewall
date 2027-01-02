// Package radius knows who joined the network through the RADIUS server.
package radius

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	every = 2 * time.Second
	keep  = 100 // answers
	// The server lets access points ask again every hour. Some never do, so a
	// device counts as connected for a day after the last sign of it.
	quiet = 24 * time.Hour
	// maxRead limits what one look takes in.
	maxRead = 4 << 20
	most    = 4096 // sessions
)

type session struct {
	Account string    `json:"account,omitempty"`
	Client  string    `json:"client"`
	Vlan    *int      `json:"vlan,omitempty"`
	Since   time.Time `json:"since"`
	Seen    time.Time `json:"seen"`
}

// Manager reads what the RADIUS server answers.
type Manager struct {
	path, events string
	neighbours   func(context.Context) map[string][]netip.Addr
	now          func() time.Time

	mu       sync.Mutex
	sessions map[string]session // by hardware address
	addrs    map[string][]netip.Addr
	recent   []api.RadiusAnswer // oldest first
}

// New returns a manager that remembers sessions in the file at path and reads
// the answers from events.
func New(path, events string) *Manager {
	m := &Manager{path: path, events: events, neighbours: neighbours, now: time.Now, sessions: map[string]session{}}
	if err := store.ReadJSON(path, &m.sessions); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("who joined the network is not known", "error", err)
	}
	if m.sessions == nil {
		m.sessions = map[string]session{}
	}
	return m
}

// Run follows the server until ctx ends, and tells set who is where.
func (m *Manager) Run(ctx context.Context, view func() model.Config, set func([]identity.Entry)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		set(m.look(ctx, view()))
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) look(ctx context.Context, c model.Config) []identity.Entry {
	if !model.RadiusOn(c) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if len(m.sessions) > 0 {
			m.sessions = map[string]session{}
			m.save()
		}
		m.recent, m.addrs = nil, nil
		return nil
	}
	b, err := take(m.events)
	if err != nil {
		slog.Error("the answers of the RADIUS server are not readable", "error", err)
	}
	m.mu.Lock()
	changed := m.read(c, b)
	for mac, s := range m.sessions {
		if m.now().Sub(s.Seen) > quiet {
			delete(m.sessions, mac)
			changed = true
		}
	}
	if changed {
		m.save()
	}
	some := len(m.sessions) > 0
	m.mu.Unlock()
	if !some {
		return nil
	}
	addrs := m.neighbours(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addrs = addrs
	var out []identity.Entry
	for mac, s := range m.sessions {
		if user := owner(c, s.Account); user != "" {
			for _, a := range addrs[mac] {
				out = append(out, identity.Entry{Addr: a, User: user})
			}
		}
	}
	return out
}

func (m *Manager) save() {
	if err := store.WriteJSON(m.path, m.sessions); err != nil {
		slog.Error("who joined the network is not saved", "error", err)
	}
}

// account finds an account that may join now.
func account(c model.Config, name string) (api.NetworkAccount, bool) {
	for _, a := range model.NetworkAccounts(c) {
		if a.Name == name {
			return a, model.MayConnect(c, a.Disabled, a.Expires, a.User)
		}
	}
	return api.NetworkAccount{}, false
}

func owner(c model.Config, name string) string {
	if a, ok := account(c, name); ok {
		return model.Str(a.User)
	}
	return ""
}

// take returns what the server wrote since the last time and empties the
// file, under the lock that the server takes for each line.
func take(path string) ([]byte, error) {
	// The server owns the directory, so what is there is not trusted.
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st, ok := i.Sys().(*syscall.Stat_t); !i.Mode().IsRegular() || !ok || st.Nlink != 1 {
		return nil, errors.New(path + " is not an ordinary file")
	}
	if i.Size() == 0 {
		return nil, nil
	}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK}); err != nil {
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EACCES) {
			return nil, nil // it writes now, so look again later
		}
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRead))
	return b, errors.Join(err, f.Truncate(0))
}

func (m *Manager) read(c model.Config, b []byte) (changed bool) {
	for l := bufio.NewScanner(bytes.NewReader(b)); l.Scan(); {
		f := strings.SplitN(l.Text(), "\t", 7)
		if len(f) != 7 {
			continue
		}
		kind, client, mac, name, device, detail := f[0], f[1], hardware(plain(f[2])), plain(f[3]), f[4], plain(f[6])
		if device != "" {
			mac, name = hardware(device), ""
		}
		now := m.now().UTC()
		if kind == "report" {
			s, known := m.sessions[mac]
			switch {
			case !known:
			case detail == "Stop":
				if s.Client == client { // not one that it left before
					delete(m.sessions, mac)
					changed = true
				}
			case now.Sub(s.Seen) > time.Minute:
				s.Seen = now
				m.sessions[mac] = s
				changed = true
			}
			continue
		}
		a := api.RadiusAnswer{Time: now, Accepted: kind == "accept", Client: client}
		if mac != "" {
			a.Mac = &mac
		}
		if name != "" {
			a.Account = &name
		}
		if n, err := strconv.Atoi(f[5]); err == nil {
			a.Vlan = &n
		}
		if !a.Accepted {
			a.Reason = model.Ptr(reason(c, name, device, detail))
			delete(m.sessions, mac)
		} else if mac != "" {
			s, known := m.sessions[mac]
			if !known || s.Account != name {
				s.Since = now
			}
			s.Account, s.Client, s.Vlan, s.Seen = name, client, a.Vlan, now
			if known || len(m.sessions) < most {
				m.sessions[mac] = s
			}
		}
		changed = true
		m.recent = append(m.recent, a)
	}
	if n := len(m.recent) - keep; n > 0 {
		m.recent = slices.Delete(m.recent, 0, n)
	}
	return changed
}

var escaped = regexp.MustCompile(`=[0-9A-Fa-f]{2}`)

// plain undoes the escapes of the server, except for characters that nobody
// can see.
func plain(s string) string {
	s = escaped.ReplaceAllStringFunc(s, func(x string) string {
		b, _ := hex.DecodeString(x[1:])
		return string(b)
	})
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

// reason says in plain words why the server refused.
func reason(c model.Config, name, device, detail string) string {
	if device != "" {
		for _, d := range c.Devices {
			if slices.ContainsFunc(model.List(d.Macs), func(s string) bool { return hardware(s) == hardware(device) }) {
				if !model.Bool(d.Admit) {
					return "The device " + d.Name + " may not join without a password"
				}
				return "The user of the device " + d.Name + " is off or has ended"
			}
		}
		return "This device is not known"
	}
	if strings.Contains(detail, "Alert read") {
		return "The device does not trust the certificate of this firewall"
	}
	if _, ok := account(c, name); !ok {
		if slices.ContainsFunc(model.NetworkAccounts(c), func(a api.NetworkAccount) bool { return a.Name == name }) {
			return "This account is off or has ended"
		}
		return "There is no account with this name"
	}
	// The outer sign-in only knows that the inner one failed.
	if strings.Contains(detail, "previously rejected") || strings.Contains(detail, "sub-module failed") {
		return "Wrong password"
	}
	return cmp.Or(detail, "The access point or switch asked without 802.1X. Choose WPA2 or WPA3 Enterprise there")
}

// hardware brings the ways to write a hardware address into one.
func hardware(s string) string {
	b, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "", ".", "").Replace(s))
	if err != nil || len(b) != 6 {
		return ""
	}
	return net.HardwareAddr(b).String()
}

// Status describes the server for c.
func (m *Manager) Status(c model.Config) api.RadiusStatus {
	out := api.RadiusStatus{Enabled: model.RadiusOn(c), Connected: []api.RadiusSession{}, Recent: []api.RadiusAnswer{}}
	if !out.Enabled {
		return out
	}
	out.Running, out.Server = listens("/proc/net/udp", render.RadiusPort), model.Ptr(model.RadiusName(c))
	m.mu.Lock()
	defer m.mu.Unlock()
	for mac, s := range m.sessions {
		x := api.RadiusSession{Mac: mac, Client: s.Client, Vlan: s.Vlan, Since: s.Since, Seen: s.Seen, Addresses: []string{}}
		if s.Account != "" {
			x.Account = &s.Account
			if u := owner(c, s.Account); u != "" {
				x.User = &u
			}
		}
		for _, a := range m.addrs[mac] {
			x.Addresses = append(x.Addresses, a.String())
		}
		out.Connected = append(out.Connected, x)
	}
	slices.SortFunc(out.Connected, func(a, b api.RadiusSession) int {
		return cmp.Or(cmp.Compare(model.Str(a.Account), model.Str(b.Account)), cmp.Compare(a.Mac, b.Mac))
	})
	out.Recent = append(out.Recent, m.recent...)
	slices.Reverse(out.Recent)
	return out
}

// listens reports whether a program has the UDP port, from the list of the
// kernel.
func listens(path string, port int) bool {
	b, err := os.ReadFile(filepath.Clean(path))
	want := ":" + strings.ToUpper(hex.EncodeToString([]byte{byte(port >> 8), byte(port)}))
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); err == nil && len(f) > 1 && strings.HasSuffix(f[1], want) {
			return true
		}
	}
	return false
}

// neighbours maps hardware addresses to the addresses that the kernel knows.
func neighbours(ctx context.Context) map[string][]netip.Addr {
	b, err := exec.CommandContext(ctx, "ip", "-j", "neigh", "show").Output()
	var seen []struct {
		Dst    string   `json:"dst"`
		Lladdr string   `json:"lladdr"`
		State  []string `json:"state"`
	}
	if err != nil || json.Unmarshal(b, &seen) != nil {
		return nil
	}
	out := map[string][]netip.Addr{}
	for _, n := range seen {
		a, err := netip.ParseAddr(n.Dst)
		if mac := hardware(n.Lladdr); err == nil && mac != "" && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !slices.Contains(n.State, "FAILED") {
			out[mac] = append(out[mac], a)
		}
	}
	return out
}
