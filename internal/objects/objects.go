// Package objects keeps the current contents of address objects. Contents of
// dns, feed and dynamic objects change while the firewall runs; everything
// that uses an object reads it from here.
package objects

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/feeds"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	defaultDNSRefresh  = 5 * time.Minute
	defaultFeedRefresh = 60 * time.Minute
	retry              = time.Minute
	// interfaceRefresh costs next to nothing, as only this machine is asked.
	interfaceRefresh = 5 * time.Second
	// catalogRetry is longer, because makers of lists shut out who asks too often.
	catalogRetry      = 15 * time.Minute
	maxDynamicEntries = 100_000
)

// ErrNotDynamic is returned when changing an object that is not dynamic.
var ErrNotDynamic = errors.New("only dynamic objects can be changed while the firewall runs")

// ErrNotFound is returned for an object that is not in the running configuration.
var ErrNotFound = errors.New("there is no such object in the running configuration")

// Contents maps object names to their addresses, merged and sorted.
type Contents map[string][]ipset.Range

type dynEntry struct {
	Value   string     `json:"value"`
	Expires *time.Time `json:"expires,omitempty"`
}

type live struct {
	source  string // what the contents were made from; a change discards them
	ranges  []ipset.Range
	macs    []string // of devices that were recognised
	by      string   // who filled it through the API
	dynamic []dynEntry
	updated time.Time
	next    time.Time
	err     string
	batches []batch              // what each download added, oldest first
	removed map[string]time.Time // when entries were taken out by hand
}

// saved is the form kept on disk, so contents survive a restart.
type saved struct {
	Source  string       `json:"source"`
	Ranges  []string     `json:"ranges,omitempty"`
	MACs    []string     `json:"macs,omitempty"`
	By      string       `json:"by,omitempty"`
	Dynamic []dynEntry   `json:"dynamic,omitempty"`
	Updated time.Time    `json:"updated"`
	Batches []savedBatch `json:"batches,omitempty"`
}

// Manager holds and refreshes the contents.
type Manager struct {
	path     string
	resolver *net.Resolver
	client   *http.Client
	onChange func()
	// Users finds the addresses that users and groups have now.
	Users func(c model.Config, names []string) []ipset.Range
	// Found lists the devices that were recognised on the network.
	Found func() []Found
	// Trapped lists the senders that connected to the honeypot in the last time.
	Trapped   func(ctx context.Context, long time.Duration) []netip.Addr
	countries sync.Mutex // the file with the addresses of countries
	addresses func(name string) ([]netip.Prefix, error)
	run       runner

	mu      sync.Mutex
	c       model.Config // with the running objects
	objects map[string]*live
	wake    chan struct{}
	changes int
	looked  time.Time // when overrides were last checked for their end
}

// network looks names up like the devices do. The firewall itself can use other
// servers, whose answers can differ from what the devices connect to.
var network = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, proto, addr string) (net.Conn, error) {
	if host, port, err := net.SplitHostPort(addr); err == nil && host == model.OwnDNS {
		addr = net.JoinHostPort("127.0.0.1", port)
	}
	return new(net.Dialer).DialContext(ctx, proto, addr)
}}

// New reads saved contents from path. onChange runs after contents changed.
func New(path string, onChange func()) *Manager {
	m := &Manager{
		path:     path,
		resolver: network,
		client:   &http.Client{Timeout: 60 * time.Second},
		onChange: onChange, addresses: addressesOf, run: execute,
		objects: map[string]*live{},
		wake:    make(chan struct{}, 1),
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return m
	}
	var all map[string]saved
	if err := json.Unmarshal(b, &all); err != nil {
		slog.Warn("saved object contents are unreadable", "error", err)
		return m
	}
	for name, s := range all {
		l := &live{source: s.Source, macs: s.MACs, by: s.By, dynamic: s.Dynamic, updated: s.Updated}
		for _, v := range s.Ranges {
			if r, err := ipset.Parse(v); err == nil {
				l.ranges = append(l.ranges, r)
			}
		}
		for _, b := range s.Batches {
			x := batch{At: b.At}
			for _, v := range b.Ranges {
				if r, err := ipset.Parse(v); err == nil {
					x.Ranges = append(x.Ranges, r)
				}
			}
			l.batches = append(l.batches, x)
		}
		m.objects[name] = l
	}
	return m
}

func source(c model.Config, a api.Address) string {
	switch a.Type {
	case api.AddressTypeDns:
		return "dns " + strings.Join(model.List(a.Values), " ")
	case api.AddressTypeFeed:
		if f, ok := ready(a); ok {
			return strings.TrimSpace("catalog " + f.Name + " " + model.Str(a.Url))
		}
		if a.Format != nil && *a.Format != "" && *a.Format != api.AddressFormatList {
			return "feed " + string(*a.Format) + " " + model.Str(a.Url)
		}
		return "feed " + model.Str(a.Url)
	case api.AddressTypeDynamic:
		return "dynamic"
	case api.AddressTypeInterface:
		return "interface " + strings.Join(model.List(a.Interfaces), " ") + " " + model.Str(a.HostPart)
	}
	return follows(c, a)
}

// ready returns the ready-made feed that a names.
func ready(a api.Address) (feeds.Feed, bool) {
	if a.Type != api.AddressTypeFeed || a.Catalog == nil {
		return feeds.Feed{}, false
	}
	return feeds.Find(string(*a.Catalog))
}

// every is the time between two updates of a.
func every(a api.Address) time.Duration {
	if a.Type == api.AddressTypeCountry {
		return 24 * time.Hour
	}
	if a.Type != api.AddressTypeDns && a.Type != api.AddressTypeFeed {
		return interfaceRefresh
	}
	t := defaultFeedRefresh
	if a.Type == api.AddressTypeDns {
		t = defaultDNSRefresh
	}
	f, catalog := ready(a)
	if catalog {
		t = f.Usual()
	}
	if r := model.Int(a.RefreshMinutes); r > 0 {
		t = time.Duration(r) * time.Minute
	}
	if catalog {
		t = max(t, f.Every())
	}
	return t
}

func refreshed(a api.Address) bool {
	return !slices.Contains([]api.AddressType{api.AddressTypeStatic, api.AddressTypeGroup, api.AddressTypeDynamic}, a.Type)
}

// Rename gives the contents of objects to those that have another name now. Define
// has to follow.
func (m *Manager) Rename(entries []model.Renamed) {
	m.mu.Lock()
	defer m.mu.Unlock()
	model.Move(m.objects, "addresses", entries)
}

// Keep remembers the contents of all objects. The function it returns brings them back,
// also what Rename and Define dropped. Define has to follow.
func (m *Manager) Keep() func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := maps.Clone(m.objects)
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.objects = old
	}
}

// Define sets the objects of the running configuration.
func (m *Manager) Define(c model.Config) {
	m.mu.Lock()
	m.c = c
	keep := map[string]*live{}
	for _, a := range c.Addresses {
		src := source(c, a)
		if src == "" {
			continue
		}
		l := m.objects[a.Name]
		if l == nil || l.source != src {
			l = &live{source: src}
		}
		if _, catalog := ready(a); !catalog && a.Type != api.AddressTypeCountry {
			l.next = time.Time{}
		} else if l.err != "" && model.Str(a.Key) != "" {
			l.next = time.Time{} // perhaps the key is right now
		} else if !l.updated.IsZero() {
			// A commit or a restart is no reason to download again.
			l.next = l.updated.Add(every(a))
		}
		keep[a.Name] = l
	}
	m.objects = keep
	m.changes++
	m.save()
	m.mu.Unlock()
	m.poke()
}

// Again fills the objects of a type now, instead of at the next time.
func (m *Manager) Again(t api.AddressType) {
	m.mu.Lock()
	for _, a := range m.c.Addresses {
		if l := m.objects[a.Name]; l != nil && a.Type == t {
			l.next = time.Time{}
		}
	}
	m.mu.Unlock()
	m.poke()
}

// Changes counts how often the contents changed, for those who follow them.
func (m *Manager) Changes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changes
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Resolve returns the contents of every object in c, which may differ from
// the running configuration while a draft is being checked.
func (m *Manager) Resolve(c model.Config) Contents {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resolve(c)
}

func (m *Manager) resolve(c model.Config) Contents {
	defs := c.Addresses
	byName := map[string]api.Address{}
	for _, a := range defs {
		byName[a.Name] = a
	}
	out := Contents{}
	var get func(name string, depth int) []ipset.Range
	get = func(name string, depth int) []ipset.Range {
		if r, done := out[name]; done {
			return r
		}
		a, ok := byName[name]
		if !ok || depth > len(defs) {
			return nil
		}
		var rs, hardware []ipset.Range
		switch a.Type {
		case api.AddressTypeStatic:
			if model.Hidden(name) {
				rs = model.OverrideRanges(c, name, time.Now())
			}
			for _, v := range model.List(a.Values) {
				if r, err := ipset.Parse(v); err == nil {
					rs = append(rs, r)
				}
			}
		case api.AddressTypeGroup:
			for _, n := range model.List(a.Members) {
				rs = append(rs, get(n, depth+1)...)
				hardware = append(hardware, out[hardwareOf(n)]...)
			}
		default:
			if l := m.objects[name]; l != nil && l.source == source(c, a) {
				rs, hardware = slices.Clone(l.ranges), fromMACs(l.macs)
				now := time.Now()
				for _, e := range l.dynamic {
					if r, err := ipset.Parse(e.Value); err == nil && (e.Expires == nil || e.Expires.After(now)) {
						rs = append(rs, r)
					}
				}
			}
			rs = append(rs, m.known(c, a, func(name string) []ipset.Range { return get(name, depth+1) })...)
		}
		rs = ipset.Merge(rs)
		out[name] = rs
		if len(hardware) > 0 {
			out[hardwareOf(name)] = ipset.Merge(hardware)
		}
		return rs
	}
	for _, a := range defs {
		get(a.Name, 0)
	}
	return out
}

// Update adds and removes entries of a dynamic object.
func (m *Manager) Update(name string, add, remove []string, ttl time.Duration) error {
	return m.edit(name, add, remove, ttl, false)
}

// forget is how long Learn leaves out an address after somebody removed it. It
// must be longer than the kernel keeps a learned source, or an address comes
// back without having sent anything.
const forget = 15 * time.Second

// Learn adds addresses to a dynamic object for ttl. Addresses that are already
// there with most of that time left stay as they are, because this is called
// again and again while traffic goes on.
func (m *Manager) Learn(name string, addrs []string, ttl time.Duration) error {
	m.mu.Lock()
	fresh := map[string]bool{}
	if l := m.objects[name]; l != nil {
		for v, t := range l.removed {
			if time.Since(t) < forget {
				fresh[v] = true
			} else {
				delete(l.removed, v)
			}
		}
		limit := time.Now().Add(ttl * 9 / 10)
		for _, e := range l.dynamic {
			fresh[e.Value] = e.Expires == nil || e.Expires.After(limit)
		}
	}
	m.mu.Unlock()
	addrs = slices.DeleteFunc(slices.Clone(addrs), func(a string) bool { return fresh[a] })
	if len(addrs) == 0 {
		return nil
	}
	return m.edit(name, addrs, nil, ttl, false)
}

// Replace sets all entries of a dynamic object.
func (m *Manager) Replace(name string, entries []string, ttl time.Duration) error {
	return m.edit(name, entries, nil, ttl, true)
}

func (m *Manager) edit(name string, add, remove []string, ttl time.Duration, replace bool) error {
	normal := func(in []string) ([]string, error) {
		var out []string
		for _, v := range in {
			r, err := ipset.Parse(v)
			if err != nil {
				return nil, err
			}
			out = append(out, r.String())
		}
		return out, nil
	}
	add, err := normal(add)
	if err != nil {
		return err
	}
	if remove, err = normal(remove); err != nil {
		return err
	}
	m.mu.Lock()
	i := slices.IndexFunc(m.c.Addresses, func(a api.Address) bool { return a.Name == name })
	if i < 0 {
		m.mu.Unlock()
		return ErrNotFound
	}
	if m.c.Addresses[i].Type != api.AddressTypeDynamic {
		m.mu.Unlock()
		return ErrNotDynamic
	}
	l := m.objects[name]
	drop := map[string]bool{}
	for _, v := range slices.Concat(add, remove) {
		drop[v] = true
	}
	next := slices.DeleteFunc(slices.Clone(l.dynamic), func(e dynEntry) bool { return replace || drop[e.Value] })
	var expires *time.Time
	if ttl > 0 {
		expires = model.Ptr(time.Now().Add(ttl))
	}
	for _, v := range add {
		if drop[v] {
			next = append(next, dynEntry{v, expires})
			delete(drop, v) // the same value twice in one request counts once
		}
	}
	if len(next) > maxDynamicEntries {
		m.mu.Unlock()
		return fmt.Errorf("a dynamic object holds at most %d entries", maxDynamicEntries)
	}
	keep := map[string]bool{}
	for _, e := range next {
		keep[e.Value] = true
	}
	for _, e := range l.dynamic {
		if !keep[e.Value] {
			if l.removed == nil {
				l.removed = map[string]time.Time{}
			}
			l.removed[e.Value] = time.Now()
		}
	}
	l.dynamic = next
	m.changes++
	l.updated = time.Now()
	m.save()
	m.mu.Unlock()
	m.onChange()
	m.poke()
	return nil
}

// Entries are the contents of a dynamic object, for the other member of a
// cluster.
type Entries struct {
	Updated time.Time  `json:"updated"`
	Entries []dynEntry `json:"entries"`
}

// Export returns the contents of the dynamic objects that changed at some time.
func (m *Manager) Export() map[string]Entries {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Entries{}
	for _, a := range m.c.Addresses {
		if l := m.objects[a.Name]; l != nil && a.Type == api.AddressTypeDynamic && !l.updated.IsZero() {
			out[a.Name] = Entries{l.updated, slices.Clone(l.dynamic)}
		}
	}
	return out
}

// Import takes over the contents that are newer than ours.
func (m *Manager) Import(in map[string]Entries) {
	m.mu.Lock()
	changed := false
	for _, a := range m.c.Addresses {
		e, ok := in[a.Name]
		l := m.objects[a.Name]
		if !ok || l == nil || a.Type != api.AddressTypeDynamic || !e.Updated.After(l.updated) || len(e.Entries) > maxDynamicEntries {
			continue
		}
		e.Entries = slices.DeleteFunc(e.Entries, func(d dynEntry) bool { _, err := ipset.Parse(d.Value); return err != nil })
		l.dynamic, l.updated, changed = e.Entries, e.Updated, true
	}
	if changed {
		m.save()
	}
	m.mu.Unlock()
	if changed {
		m.onChange()
		m.poke()
	}
}

// Status describes the running objects. A name limits it to one object.
func (m *Manager) Status(name string) []api.ObjectStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	contents := m.resolve(m.c)
	out := []api.ObjectStatus{}
	for _, a := range m.c.Addresses {
		if name != "" && a.Name != name || model.Hidden(a.Name) {
			continue
		}
		rs := contents[a.Name]
		s := api.ObjectStatus{Name: a.Name, Type: string(a.Type), Live: Live(m.c, a.Name), Count: len(rs), Entries: []string{}}
		if macs := contents.MACs(m.c, a.Name); len(macs) > 0 {
			s.Hardware = &macs
		}
		by := ""
		for _, r := range rs[:min(len(rs), 1000)] {
			s.Entries = append(s.Entries, r.String())
		}
		if l := m.objects[a.Name]; l != nil {
			if by = l.by; !l.updated.IsZero() {
				s.Updated = &l.updated
			}
			if l.err != "" {
				s.Error = &l.err
			}
		}
		s.Origin = origin(m.c, a, by)
		out = append(out, s)
	}
	return out
}

func (m *Manager) save() {
	all := map[string]saved{}
	for name, l := range m.objects {
		s := saved{Source: l.source, MACs: l.macs, By: l.by, Dynamic: l.dynamic, Updated: l.updated}
		for _, r := range l.ranges {
			s.Ranges = append(s.Ranges, r.String())
		}
		for _, b := range l.batches {
			x := savedBatch{At: b.At}
			for _, r := range b.Ranges {
				x.Ranges = append(x.Ranges, r.String())
			}
			s.Batches = append(s.Batches, x)
		}
		all[name] = s
	}
	if err := store.WriteJSON(m.path, all); err != nil {
		slog.Error("cannot save object contents", "error", err)
	}
}

// Run refreshes objects until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	for {
		wait := m.refreshDue(ctx)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-m.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// refreshDue updates what is due and returns the time until the next update.
func (m *Manager) refreshDue(ctx context.Context) time.Duration {
	now := time.Now()
	changed := false
	var due []api.Address
	m.mu.Lock()
	threats, _ := model.Threats(m.c)
	for _, o := range model.List(threats.Overrides) {
		changed = changed || o.Until != nil && o.Until.After(m.looked) && !o.Until.After(now)
	}
	m.looked = now
	c := m.c
	for _, a := range m.c.Addresses {
		l := m.objects[a.Name]
		if l == nil {
			continue
		}
		n := len(l.dynamic)
		l.dynamic = slices.DeleteFunc(l.dynamic, func(e dynEntry) bool { return e.Expires != nil && !e.Expires.After(now) })
		changed = changed || len(l.dynamic) != n
		if refreshed(a) && !l.next.After(now) {
			due = append(due, a)
		}
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	for _, a := range due {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			var macs []string
			var fixed []ipset.Range
			if m.Found != nil && Recognises(a) {
				macs, fixed = recognised(c, a, m.Found())
			}
			rs, err := m.fetch(ctx, c, a, macs)
			rs = ipset.Merge(append(rs, fixed...))
			m.mu.Lock()
			defer m.mu.Unlock()
			l := m.objects[a.Name]
			if l == nil || l.source != source(c, a) {
				return
			}
			if err != nil {
				l.err = err.Error()
				l.next = time.Now().Add(min(retry, every(a)))
				if _, catalog := ready(a); catalog {
					l.next = time.Now().Add(catalogRetry)
				}
				return
			}
			if a.Type == api.AddressTypeFeed {
				l.gained(rs, time.Now())
			}
			l.err, l.updated, l.next = "", time.Now(), time.Now().Add(every(a))
			if !slices.Equal(l.ranges, rs) || !slices.Equal(l.macs, macs) {
				l.ranges, l.macs = rs, macs
				changed = true
			}
		})
	}
	wg.Wait()

	m.mu.Lock()
	next := time.Now().Add(time.Hour)
	earlier := func(t time.Time) {
		if t.Before(next) {
			next = t
		}
	}
	for _, a := range m.c.Addresses {
		if l := m.objects[a.Name]; l != nil {
			if refreshed(a) {
				earlier(l.next)
			}
			for _, e := range l.dynamic {
				if e.Expires != nil {
					earlier(*e.Expires)
				}
			}
		}
	}
	now = time.Now()
	for _, o := range model.List(threats.Overrides) {
		if o.Until != nil && o.Until.After(now) {
			earlier(*o.Until)
		}
	}
	if changed {
		m.changes++
		m.save()
	}
	m.mu.Unlock()
	if changed {
		m.onChange()
	}
	return max(time.Until(next), 0) + 10*time.Millisecond
}

func (m *Manager) fetch(ctx context.Context, c model.Config, a api.Address, macs []string) ([]ipset.Range, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	switch a.Type {
	case api.AddressTypeInterface:
		return networks(a, m.addresses)
	case api.AddressTypeZone:
		return m.behind(ctx, zoneInterfaces(c, a))
	case api.AddressTypeDevice, api.AddressTypeUser:
		return m.uses(ctx, append(objectMACs(c, a), macs...))
	case api.AddressTypeTag:
		return m.tagged(ctx, c, a)
	case api.AddressTypeCountry:
		return m.within(ctx, a)
	case api.AddressTypeHoneypot:
		var rs []ipset.Range
		if m.Trapped != nil {
			for _, x := range m.Trapped(ctx, model.HitTime(a)) {
				rs = append(rs, ipset.Range{From: x, To: x})
			}
		}
		return ipset.Merge(rs), nil
	}
	if a.Type == api.AddressTypeDns {
		var rs []ipset.Range
		for _, host := range model.List(a.Values) {
			addrs, err := m.resolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("cannot look up %s", host)
			}
			for _, ip := range addrs {
				ip = ip.Unmap()
				rs = append(rs, ipset.Range{From: ip, To: ip})
			}
		}
		return ipset.Merge(rs), nil
	}
	f, _ := ready(a)
	format := api.AddressFormatList
	if f.Name == "" && a.Format != nil && *a.Format != "" {
		format = *a.Format
	}
	return feeds.Download(ctx, m.client, f, format, feeds.Access{URL: model.Str(a.Url), Username: model.Str(a.Username), Key: model.Str(a.Key), Header: model.Str(a.KeyHeader)})
}
