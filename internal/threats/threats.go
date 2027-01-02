// Package threats follows threat blocking: it lets network cards drop listed
// senders early, ends connections to addresses that a list gained, and keeps
// what was stopped for a week. The rules in internal/render/threats.go decide
// and log. They also work without this package.
package threats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf/link"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
	"github.com/azrtydxb/Kuvryn-Guard/internal/system"
)

const (
	keep        = 7 * 24 * time.Hour
	countEvery  = 10 * time.Second
	saveEvery   = 5 * time.Minute
	maxDevices  = 1000
	showDevices = 100
	// alertEvery limits alerts about one device and one list.
	alertEvery = time.Hour
)

// packets are counts of what was stopped.
type packets struct {
	In  int64 `json:"in"`
	Out int64 `json:"out"`
}

// device is somebody inside who tried to reach a listed address.
type device struct {
	api.ThreatDevice
	Told time.Time `json:"told"`
}

// record is what is kept on disk.
type record struct {
	Hours   map[int64]map[string]packets `json:"hours"` // by start of the hour, then list
	Devices map[string]*device           `json:"devices"`
}

// port is a physical port and the program on it.
type port struct {
	index  int
	link   link.Link
	reason string // why there is none
}

// Manager follows the running configuration.
type Manager struct {
	path    string
	objects *objects.Manager

	mu     sync.Mutex
	record record
	saved  time.Time
	dirty  bool

	// Only Follow uses these, except for ports.
	shape   string // what the program was made from
	changes int
	filter  *filter
	lists   []string
	quiet   map[string]bool // lists that only write to the log
	ports   map[string]*port
	last    map[string]int64 // counters, as they were
	counted time.Time
}

// New reads what was kept in path.
func New(path string, o *objects.Manager) *Manager {
	m := &Manager{path: path, objects: o, ports: map[string]*port{}, last: map[string]int64{}, saved: time.Now()}
	if err := store.ReadJSON(path, &m.record); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("the record of blocked threats is unreadable", "error", err)
		m.record = record{}
	}
	if m.record.Hours == nil {
		m.record.Hours = map[int64]map[string]packets{}
	}
	if m.record.Devices == nil {
		m.record.Devices = map[string]*device{}
	}
	return m
}

// Follow puts c in force. It costs nothing while threat blocking is off.
func (m *Manager) Follow(ctx context.Context, c model.Config) {
	t, on := model.Threats(c)
	if !on {
		if m.shape != "" {
			m.count(ctx)
			m.detach()
			m.shape, m.lists = "", nil
			m.Save()
		}
		return
	}
	if time.Since(m.counted) >= countEvery {
		m.count(ctx)
	}
	ports := render.EarlyPorts(c)
	b, _ := json.Marshal([]any{t, ports, c.Addresses, model.ThreatInterfaces(c)})
	shape, changes := string(b), m.objects.Changes()
	if shape != m.shape || changes != m.changes {
		contents := m.objects.Resolve(c)
		m.count(ctx) // the new program starts at zero
		m.mu.Lock()
		m.lists, m.quiet = nil, map[string]bool{}
		var all []render.ThreatList
		for _, l := range render.ThreatLists(c) {
			m.lists = append(m.lists, l.Name)
			m.quiet[l.Name] = l.Action == api.ThreatRuleActionLog
			all = append(all, l)
		}
		m.mu.Unlock()
		// First, because the fast path would carry the packets past the log that
		// the program lets through for it.
		if err := cut(ctx, c, contents); err != nil && ctx.Err() == nil {
			slog.Warn("cannot end connections to listed addresses", "error", err)
		}
		m.renew(c, all, contents, ports)
		m.shape, m.changes = shape, changes
	}
	m.attach(c, ports)
	if time.Since(m.saved) >= saveEvery {
		m.Save()
	}
}

// renew makes a program with the present lists and swaps it in, so there is no
// moment without one.
func (m *Manager) renew(c model.Config, all []render.ThreatList, contents objects.Contents, ports []string) {
	var next *filter
	if len(ports) > 0 {
		var lists [][]ipset.Range
		for _, l := range all {
			var rs []ipset.Range
			if l.Early() {
				rs = l.Ranges(contents)
			}
			lists = append(lists, rs)
		}
		var err error
		if next, err = newFilter(lists, render.ThreatRanges(c, contents)); err != nil {
			slog.Warn("network cards cannot drop listed senders, the rules do it", "error", err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, p := range m.ports {
		if p.link != nil && next != nil {
			if err := p.link.Update(next.prog); err == nil {
				continue
			}
		}
		m.drop(name)
	}
	m.filter.close()
	m.filter = next
}

// drop forgets a port. The caller holds the lock.
func (m *Manager) drop(name string) {
	if p := m.ports[name]; p != nil && p.link != nil {
		_ = p.link.Close()
	}
	delete(m.ports, name)
}

func (m *Manager) detach() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range m.ports {
		m.drop(name)
	}
	m.filter.close()
	m.filter = nil
}

// attach puts the program on ports that have none yet, also on a port that
// went away and came back.
func (m *Manager) attach(c model.Config, ports []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range m.ports {
		if !slices.Contains(ports, name) {
			m.drop(name)
		}
	}
	sizes := model.MTUs(c)
	for _, name := range ports {
		d, err := net.InterfaceByName(name)
		if err != nil {
			m.drop(name)
			continue
		}
		if s := sizes[name]; s > 0 && s != d.MTU {
			// Some drivers refuse another packet size while a program is there. It comes
			// back when the port has its size.
			m.drop(name)
			m.ports[name] = &port{reason: "The port is waiting for its MTU"}
			continue
		}
		if p := m.ports[name]; p != nil && p.index == d.Index {
			continue
		}
		m.drop(name)
		p := &port{index: d.Index}
		if m.filter == nil {
			p.reason = "This kernel does not take the program"
		} else if p.link, err = link.AttachXDP(link.XDPOptions{Program: m.filter.prog, Interface: d.Index, Flags: link.XDPDriverMode}); err != nil {
			// The kernel could run it for any card, but only after the work we
			// want to save.
			p.link, p.reason = nil, "The driver of this network card cannot do it"
			slog.Info("the driver cannot drop listed senders, the rules do it", "port", name, "error", err)
		}
		m.ports[name] = p
	}
}

// cut ends connections that began before an address was listed. The fast path
// would carry them on without asking the rules.
func cut(ctx context.Context, c model.Config, contents objects.Contents) error {
	never := render.ThreatRanges(c, contents)
	var lists []ipset.Range
	for _, l := range render.ThreatLists(c) {
		if l.Action == api.ThreatRuleActionBlock {
			lists = append(lists, l.Ranges(contents)...)
		}
	}
	if len(lists) == 0 {
		return nil
	}
	lists = ipset.Merge(lists)
	var own []ipset.Range // servers of our own with public addresses
	for _, i := range c.Interfaces {
		for _, a := range model.List(i.Addresses) {
			if p, err := netip.ParsePrefix(a); err == nil {
				own = append(own, ipset.FromPrefix(p))
			}
		}
	}
	own = ipset.Merge(own)
	return diag.Cut(ctx, func(a netip.Addr) bool {
		return ipset.Contains(lists, a) && !ipset.Contains(never, a) && !ipset.Contains(own, a)
	})
}

// count adds what was stopped since the last time.
func (m *Manager) count(ctx context.Context) {
	m.counted = time.Now()
	if len(m.lists) == 0 {
		return
	}
	now, err := system.Counters(ctx)
	if err != nil {
		slog.Debug("cannot read the counters", "error", err)
		return
	}
	if m.filter != nil {
		early, err := m.filter.counts(len(m.lists))
		if err != nil {
			slog.Warn("cannot read what network cards dropped", "error", err)
			return
		}
		for i, l := range m.lists {
			now["early_"+l] = early[i]
		}
	}
	m.add(now, m.counted)
}

func (m *Manager) add(now map[string]int64, at time.Time) {
	since := func(name string) int64 {
		n, old := now[name], m.last[name]
		m.last[name] = n
		if n < old { // loading the rules starts at zero again
			return n
		}
		return n - old
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.lists {
		in, out := since(render.ThreatCounter("in", l))+since("early_"+l), since(render.ThreatCounter("out", l))
		if in+out == 0 {
			continue
		}
		hour := at.Truncate(time.Hour).Unix()
		if m.record.Hours[hour] == nil {
			m.record.Hours[hour] = map[string]packets{}
		}
		p := m.record.Hours[hour][l]
		m.record.Hours[hour][l] = packets{p.In + in, p.Out + out}
		m.dirty = true
	}
}

// Seen takes the log entry of something that was stopped.
func (m *Manager) Seen(e api.Event) {
	if e.Listed == nil || *e.Listed != api.EventListedDestination {
		return
	}
	who, to, list := model.Str(e.Source), model.Str(e.Destination), model.Str(e.List)
	m.mu.Lock()
	if m.quiet[list] {
		m.mu.Unlock()
		return
	}
	d := m.record.Devices[who]
	if d == nil {
		if len(m.record.Devices) >= maxDevices {
			m.forgetOldest()
		}
		d = &device{}
		d.Address = who
		m.record.Devices[who] = d
	}
	tell := d.List != list || e.Time.Sub(d.Told) >= alertEvery
	if tell {
		d.Told = e.Time
	}
	d.Destination, d.List, d.Last = to, list, e.Time
	d.Attempts++
	m.dirty = true
	m.mu.Unlock()
	if tell {
		did := "It was stopped"
		if e.Action != nil && *e.Action == api.EventActionAlert {
			did = "It was let through"
		}
		events.Publish("threat", who, fmt.Sprintf("%s tried to reach %s, which is on the list %s. %s. Check this device", who, to, list, did))
	}
}

func (m *Manager) forgetOldest() {
	oldest := ""
	for a, d := range m.record.Devices {
		if oldest == "" || d.Last.Before(m.record.Devices[oldest].Last) {
			oldest = a
		}
	}
	delete(m.record.Devices, oldest)
}

// expire forgets what is older than a week. The caller holds the lock.
func (m *Manager) expire(now time.Time) {
	for h := range m.record.Hours {
		if now.Sub(time.Unix(h, 0)) > keep {
			delete(m.record.Hours, h)
		}
	}
	for a, d := range m.record.Devices {
		if now.Sub(d.Last) > keep {
			delete(m.record.Devices, a)
		}
	}
}

// Save writes the record to disk, if it changed.
func (m *Manager) Save() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saved = time.Now()
	if !m.dirty {
		return
	}
	m.expire(m.saved)
	if err := store.WriteJSON(m.path, m.record); err != nil {
		slog.Error("cannot save the record of blocked threats", "error", err)
		return
	}
	m.dirty = false
}

// Status tells what was stopped, for the running configuration c.
func (m *Manager) Status(c model.Config) api.ThreatStatus {
	t, on := model.Threats(c)
	out := api.ThreatStatus{Active: on, Lists: []api.ThreatListStatus{}, Hours: []api.ThreatHour{}, Devices: []api.ThreatDevice{}, Ports: []api.ThreatPort{}}
	contents := map[string]api.ObjectStatus{}
	if on {
		for _, o := range m.objects.Status("") {
			contents[o.Name] = o
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.expire(now)
	total := map[string]packets{}
	for _, lists := range m.record.Hours {
		for l, p := range lists {
			total[l] = packets{total[l].In + p.In, total[l].Out + p.Out}
		}
	}
	names := model.List(t.Lists)
	if slices.Contains(model.ThreatObjects(c), model.ThreatBlocked) {
		names = append([]string{model.ThreatOverrides}, names...)
	}
	for _, l := range names {
		o := contents[l]
		if l == model.ThreatOverrides {
			o.Count = len(model.OverrideRanges(c, model.ThreatBlocked, time.Now()))
		}
		out.Lists = append(out.Lists, api.ThreatListStatus{Name: l, Entries: o.Count, Updated: o.Updated, Error: o.Error, PacketsIn: total[l].In, PacketsOut: total[l].Out})
	}
	for i := 23; i >= 0; i-- {
		h := now.Truncate(time.Hour).Add(-time.Duration(i) * time.Hour)
		x := api.ThreatHour{Time: h}
		for _, p := range m.record.Hours[h.Unix()] {
			x.PacketsIn += p.In
			x.PacketsOut += p.Out
		}
		out.Hours = append(out.Hours, x)
	}
	for _, d := range m.record.Devices {
		out.Devices = append(out.Devices, d.ThreatDevice)
	}
	slices.SortFunc(out.Devices, func(a, b api.ThreatDevice) int { return b.Last.Compare(a.Last) })
	out.Devices = out.Devices[:min(len(out.Devices), showDevices)]
	for name, p := range m.ports {
		x := api.ThreatPort{Name: name, Early: p.link != nil}
		if p.reason != "" {
			x.Reason = model.Ptr(p.reason)
		}
		out.Ports = append(out.Ports, x)
	}
	slices.SortFunc(out.Ports, func(a, b api.ThreatPort) int { return strings.Compare(a.Name, b.Name) })
	return out
}
