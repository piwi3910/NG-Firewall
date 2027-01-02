// Package discover finds the devices on the inside networks and remembers them.
// It looks at who the firewall talks to, looks for others from time to time, and
// asks each device for its name.
package discover

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	lookEvery   = 10 * time.Second
	wakeEvery   = time.Minute      // for devices that are quiet
	searchEvery = 15 * time.Minute // for devices that never use the firewall
	askEvery    = 12 * time.Hour
	saveEvery   = 10 * time.Minute
	// connected is how long ago a device may have answered to count as here.
	connected = 3 * time.Minute
	// learning is how long everything is new to a firewall that just started
	// to look, so nothing is worth a report.
	learning = time.Hour

	forgetDays = 30
	// fading is how long the kernel can still know a device that no longer exists.
	fading    = 10 * time.Minute
	most      = 3000 // devices. A made up address costs an attacker nothing
	addresses = 12   // of one device
	largest   = 1024 // addresses in a network that is searched
	pause     = 20 * time.Millisecond
)

// Neighbour is a device that the kernel knows on a connected network.
type Neighbour struct {
	Address, Interface, MAC string
	// Alive is set when it answered a moment ago.
	Alive bool
}

// record is what is remembered about a device.
type record struct {
	MAC         string    `json:"mac"`
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
	Interface   string    `json:"interface"`
	Addresses   []address `json:"addresses"`
	Hostname    string    `json:"hostname,omitempty"` // from DHCP
	Name        string    `json:"name,omitempty"`     // that it calls itself
	Maker       string    `json:"maker,omitempty"`
	Model       string    `json:"model,omitempty"`
	About       string    `json:"about,omitempty"`
	Services    []string  `json:"services,omitempty"`
	Habit       habit     `json:"habit,omitzero"`
	asked, woke time.Time
	reported    bool
}

type address struct {
	Address string    `json:"address"`
	Last    time.Time `json:"last"`
}

// Device is what is known about a device.
type Device struct {
	MAC, Interface     string
	Addresses          []string // the newest first
	Hostname, Name     string
	Maker, Model       string
	Kind               api.DeviceKind
	System             api.DeviceSystem
	Connected, Private bool
	First, Last        time.Time
}

// Manager finds devices.
type Manager struct {
	// These tell who the kernel knows, the inside networks and names from DHCP.
	Neighbours func(context.Context) ([]Neighbour, error)
	Inside     func(model.Config) []diag.Inside
	Names      func() map[string]string // by hardware address
	// Joined hears of each device that was never here before, also when nobody
	// wants an alert about that. It can be missing.
	Joined func(a netip.Addr, text string)

	path  string
	dir   string // of the lists of makers
	ports ports
	now   func() time.Time
	again chan struct{}

	mu      sync.Mutex
	since   time.Time
	devices map[string]*record
	habits  map[string]habit     // of devices that are not known yet
	gone    map[string]time.Time // until when to ignore what no longer exists
	inside  []diag.Inside
	changed bool
	saved   time.Time
}

type file struct {
	Since   time.Time `json:"since"`
	Devices []*record `json:"devices"`
}

// New continues with the devices in the file at path.
func New(path string) *Manager {
	m := &Manager{path: path, dir: makersDir, ports: usual, now: time.Now, again: make(chan struct{}, 1), devices: map[string]*record{}, habits: map[string]habit{}, gone: map[string]time.Time{}}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		slog.Warn("the list of devices is not readable, so it starts anew", "error", err)
		return m
	}
	m.since = f.Since
	for _, r := range f.Devices {
		if r != nil {
			r.reported = true
			m.devices[r.MAC] = r
		}
	}
	return m
}

func settings(c model.Config) api.DeviceDetection {
	if c.DeviceDetection == nil {
		return api.DeviceDetection{}
	}
	return *c.DeviceDetection
}

// Run looks for devices until ctx ends. config returns what is in force here.
func (m *Manager) Run(ctx context.Context, config func() model.Config) {
	defer m.Save()
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	var searched time.Time
	busy := make(chan struct{}, 1) // one search at a time
	asking := make(chan struct{}, 8)
	go m.listen(ctx)
	for {
		c := config()
		s := settings(c)
		if model.Bool(s.Disabled) {
			m.forget()
			searched = time.Time{}
		} else {
			inside := m.Inside(c)
			m.mu.Lock()
			m.inside = inside
			m.mu.Unlock()
			m.look(ctx, inside)
			m.expire(model.Int(s.ForgetDays))
			if !model.Bool(s.ListenOnly) {
				if m.now().Sub(searched) > searchEvery {
					select {
					case busy <- struct{}{}:
						searched = m.now()
						go func() {
							defer func() { <-busy }()
							m.search(ctx, inside)
						}()
					default:
					}
				}
				m.wake(inside)
				for _, r := range m.unasked() {
					select {
					case asking <- struct{}{}:
						go func() {
							defer func() { <-asking }()
							m.ask(ctx, r)
						}()
					default: // with the next look
						m.later(r.MAC)
					}
				}
			}
			m.report(model.Bool(s.Report), model.Bool(s.ListenOnly))
			m.mu.Lock()
			due := m.changed && m.now().Sub(m.saved) > saveEvery
			m.mu.Unlock()
			if due {
				m.Save()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-m.again:
			searched = time.Time{}
		case <-t.C:
		}
	}
}

// Search looks for devices now.
func (m *Manager) Search() {
	select {
	case m.again <- struct{}{}:
	default:
	}
}

func within(inside []diag.Inside, iface string, a netip.Addr) bool {
	return slices.ContainsFunc(inside, func(i diag.Inside) bool { return i.Interface == iface && i.Network.Contains(a) && i.Own != a })
}

// look remembers who the kernel talked to.
func (m *Manager) look(ctx context.Context, inside []diag.Inside) {
	seen, err := m.Neighbours(ctx)
	if err != nil {
		return // the next look tries again
	}
	names := m.Names()
	now := m.now()
	m.mu.Lock()
	var fresh []string
	if m.since.IsZero() {
		m.since, m.changed = now, true
	}
	for _, n := range seen {
		a, err := netip.ParseAddr(n.Address)
		hw, err2 := net.ParseMAC(n.MAC)
		if err != nil || err2 != nil || len(hw) != 6 || hw[0]&1 != 0 || !within(inside, n.Interface, a) {
			continue
		}
		mac := hw.String()
		if t, ok := m.gone[mac]; ok && now.Before(t) {
			continue // it shuts down, or only the kernel still knows it
		}
		delete(m.gone, mac)
		r := m.devices[mac]
		if r == nil {
			if len(m.devices) >= most {
				m.dropOldest()
			}
			// What the kernel remembers can be older, but nobody knows how much.
			r = &record{MAC: mac, First: now, Last: now, Interface: n.Interface}
			m.devices[mac], m.changed = r, true
			fresh = append(fresh, mac)
		}
		i := slices.IndexFunc(r.Addresses, func(x address) bool { return x.Address == n.Address })
		if i < 0 {
			r.Addresses, i, m.changed = append(r.Addresses, address{n.Address, now}), len(r.Addresses), true
		}
		if n.Alive {
			r.Last, r.Interface, r.Addresses[i].Last, m.changed = now, n.Interface, now, true
		}
		if len(r.Addresses) > addresses {
			slices.SortStableFunc(r.Addresses, func(a, b address) int { return b.Last.Compare(a.Last) })
			r.Addresses = r.Addresses[:addresses]
		}
	}
	for mac, r := range m.devices {
		if p, ok := m.habits[mac]; ok {
			r.Habit, m.changed = p, true
			delete(m.habits, mac)
		}
		// Another DHCP server may know the name, and then only the request has it.
		if n := clean(cmp.Or(names[mac], r.Habit.Hostname)); n != "" && n != r.Hostname {
			r.Hostname, m.changed = n, true
		}
	}
	m.mu.Unlock()
	if len(fresh) == 0 {
		return
	}
	found := makers(m.dir, fresh)
	m.mu.Lock()
	defer m.mu.Unlock()
	for mac, n := range found {
		if r := m.devices[mac]; r != nil {
			r.Maker = n
		}
	}
}

func (m *Manager) dropOldest() {
	old := ""
	for mac, r := range m.devices {
		if old == "" || r.Last.Before(m.devices[old].Last) {
			old = mac
		}
	}
	delete(m.devices, old)
}

func (m *Manager) expire(days int) {
	if days == 0 {
		days = forgetDays
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for mac, r := range m.devices {
		if m.now().Sub(r.Last) > time.Duration(days)*24*time.Hour {
			delete(m.devices, mac)
			m.changed = true
		}
	}
}

// Gone drops devices that no longer exist, such as deleted virtual machines.
func (m *Manager) Gone(macs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, mac := range macs {
		if _, ok := m.devices[mac]; ok {
			delete(m.devices, mac)
			m.changed = true
		}
		m.gone[mac] = m.now().Add(fading)
		delete(m.habits, mac)
	}
}

// forget drops everything, because somebody turned this off.
func (m *Manager) forget() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inside, m.habits = nil, map[string]habit{}
	if m.since.IsZero() && len(m.devices) == 0 {
		return
	}
	m.since, m.devices, m.changed = time.Time{}, map[string]*record{}, false
	if err := os.Remove(m.path); err != nil && !os.IsNotExist(err) {
		slog.Error("the list of devices is not deleted", "error", err)
	}
}

// Touch sends an empty packet to an address, so the kernel has to find out
// whether somebody has it.
func Touch(iface string, a netip.Addr) {
	d := dialer(iface)
	d.Timeout = time.Second
	if c, err := d.Dial("udp", net.JoinHostPort(a.String(), "9")); err == nil {
		_, _ = c.Write(nil)
		c.Close()
	}
}

// wake finds out whether devices that said nothing for a while are still here.
func (m *Manager) wake(inside []diag.Inside) {
	type target struct {
		iface string
		a     netip.Addr
	}
	var ts []target
	now := m.now()
	m.mu.Lock()
	for _, r := range m.devices {
		quiet := now.Sub(r.Last)
		if quiet < wakeEvery || quiet > connected+wakeEvery || now.Sub(r.woke) < wakeEvery/2 {
			continue // the search looks for those that left
		}
		r.woke = now
		if a, ok := r.reach(); ok && within(inside, r.Interface, a) {
			ts = append(ts, target{r.Interface, a})
		}
	}
	m.mu.Unlock()
	for _, t := range ts {
		Touch(t.iface, t.a)
	}
}

// reach returns the newest address, IPv4 if there is one.
func (r *record) reach() (netip.Addr, bool) {
	var best netip.Addr
	var last time.Time
	for _, x := range r.Addresses {
		a, err := netip.ParseAddr(x.Address)
		if err == nil && (!best.IsValid() || a.Is4() && !best.Is4() || a.Is4() == best.Is4() && x.Last.After(last)) {
			best, last = a, x.Last
		}
	}
	return best, best.IsValid()
}

// search asks for every address of the inside networks.
func (m *Manager) search(ctx context.Context, inside []diag.Inside) {
	for _, i := range inside {
		dev, err := net.InterfaceByName(i.Interface)
		if err != nil || len(dev.HardwareAddr) != 6 || dev.Flags&net.FlagUp == 0 {
			continue // a tunnel has no devices to look for
		}
		for a := range hosts(i.Network) {
			if a != i.Own {
				Touch(i.Interface, a)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
		}
	}
}

// hosts goes through the addresses of a network, if there are not too many.
func hosts(n netip.Prefix) func(func(netip.Addr) bool) {
	return func(yield func(netip.Addr) bool) {
		bits := 32 - n.Bits()
		if !n.Addr().Is4() || bits < 1 || 1<<bits > largest {
			return
		}
		b := n.Masked().Addr().As4()
		first, count := binary.BigEndian.Uint32(b[:]), uint32(1)<<bits
		from, to := uint32(1), count-1
		if bits == 1 {
			from, to = 0, 2 // a network of two has no address for all
		}
		for i := from; i < to; i++ {
			binary.BigEndian.PutUint32(b[:], first+i)
			if !yield(netip.AddrFrom4(b)) {
				return
			}
		}
	}
}

// unasked returns devices that are here and were not asked for their name lately.
func (m *Manager) unasked() []record {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	var out []record
	for _, r := range m.devices {
		if a, ok := r.reach(); ok && a.Is4() && now.Sub(r.Last) < connected && now.Sub(r.asked) > askEvery {
			r.asked = now
			c := *r
			c.Addresses = slices.Clone(r.Addresses)
			out = append(out, c)
		}
	}
	return out
}

func (m *Manager) later(mac string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.devices[mac]; r != nil {
		r.asked = time.Time{}
	}
}

func (m *Manager) ask(ctx context.Context, r record) {
	a, _ := r.reach()
	m.learn(r.MAC, ask(ctx, r.Interface, a, m.ports))
}

func (m *Manager) learn(mac string, a answers) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.devices[mac]
	if r == nil {
		return
	}
	// A device that sleeps says nothing. What it said before still holds.
	for _, x := range []struct {
		to   *string
		from string
	}{{&r.Name, a.Name}, {&r.Model, a.Model}, {&r.About, a.About}} {
		if x.from != "" && *x.to != x.from {
			*x.to, m.changed = x.from, true
		}
	}
	if r.Maker == "" && a.Maker != "" {
		r.Maker, m.changed = maker(a.Maker), true
	}
	if len(a.Services) > 0 {
		r.Services = a.Services
	}
}

// report tells about devices that were never here before.
func (m *Manager) report(on, listenOnly bool) {
	m.mu.Lock()
	var texts [][2]string
	now := m.now()
	for _, r := range m.devices {
		// Give it the time to say its name.
		if r.reported || !listenOnly && now.Sub(r.First) < 2*lookEvery {
			continue
		}
		r.reported = true
		if r.First.Sub(m.since) < learning {
			continue
		}
		name := cmp.Or(r.Hostname, r.Name, r.MAC)
		about := r.MAC
		if r.Maker != "" {
			about = r.Maker + ", " + r.MAC
		}
		a, _ := r.reach()
		text := fmt.Sprintf("A new device joined the network: %s (%s) at %s on %s", name, about, a, r.Interface)
		if m.Joined != nil && a.IsValid() {
			m.Joined(a, text)
		}
		if on {
			texts = append(texts, [2]string{name, text})
		}
	}
	m.mu.Unlock()
	for _, t := range texts {
		events.Publish("device", t[0], t[1])
	}
}

// List returns all devices that are remembered.
func (m *Manager) List() []Device {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	out := []Device{}
	for _, mac := range slices.Sorted(maps.Keys(m.devices)) {
		r := m.devices[mac]
		d := Device{MAC: mac, Interface: r.Interface, Hostname: r.Hostname, Name: r.Name, Maker: r.Maker, Model: r.Model,
			Kind: r.kind(), System: r.system(), Connected: now.Sub(r.Last) < connected, Private: private(mac), First: r.First, Last: r.Last}
		as := slices.Clone(r.Addresses)
		slices.SortStableFunc(as, func(a, b address) int {
			return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(strings.Count(a.Address, ":"), strings.Count(b.Address, ":")), cmp.Compare(a.Address, b.Address))
		})
		for i, a := range as {
			// Of a device that is here, only the addresses that it uses.
			if i == 0 || r.Last.Sub(a.Last) < time.Hour {
				d.Addresses = append(d.Addresses, a.Address)
			}
		}
		out = append(out, d)
	}
	return out
}

// Save writes the devices to disk, if something changed.
func (m *Manager) Save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.changed {
		return
	}
	f := file{Since: m.since}
	for _, mac := range slices.Sorted(maps.Keys(m.devices)) {
		f.Devices = append(f.Devices, m.devices[mac])
	}
	b, err := json.Marshal(f)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(m.path), 0o755)
	}
	if err == nil {
		err = store.Write(m.path, b, 0o600)
	}
	if err != nil {
		slog.Error("the list of devices is not saved", "error", err)
	}
	m.changed, m.saved = false, m.now()
}
