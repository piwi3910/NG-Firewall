// Package objects keeps the current contents of address objects. Contents of
// dns, feed and dynamic objects change while the firewall runs; everything
// that uses an object reads it from here.
package objects

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ipset"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/store"
)

const (
	defaultDNSRefresh  = 5 * time.Minute
	defaultFeedRefresh = 60 * time.Minute
	retry              = time.Minute
	maxFeedBytes       = 32 << 20
	maxFeedEntries     = 300_000
	maxDynamicEntries  = 100_000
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
	dynamic []dynEntry
	updated time.Time
	next    time.Time
	err     string
	removed map[string]time.Time // when entries were taken out by hand
}

// saved is the form kept on disk, so contents survive a restart.
type saved struct {
	Source  string     `json:"source"`
	Ranges  []string   `json:"ranges,omitempty"`
	Dynamic []dynEntry `json:"dynamic,omitempty"`
	Updated time.Time  `json:"updated"`
}

// Manager holds and refreshes the contents.
type Manager struct {
	path     string
	resolver *net.Resolver
	client   *http.Client
	onChange func()

	mu      sync.Mutex
	defs    []api.Address
	objects map[string]*live
	wake    chan struct{}
}

// New reads saved contents from path. onChange runs after contents changed.
func New(path string, onChange func()) *Manager {
	m := &Manager{
		path:     path,
		resolver: net.DefaultResolver,
		client:   &http.Client{Timeout: 60 * time.Second},
		onChange: onChange,
		objects:  map[string]*live{},
		wake:     make(chan struct{}, 1),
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
		l := &live{source: s.Source, dynamic: s.Dynamic, updated: s.Updated}
		for _, v := range s.Ranges {
			if r, err := ipset.Parse(v); err == nil {
				l.ranges = append(l.ranges, r)
			}
		}
		m.objects[name] = l
	}
	return m
}

func source(a api.Address) string {
	switch a.Type {
	case api.AddressTypeDns:
		return "dns " + strings.Join(model.List(a.Values), " ")
	case api.AddressTypeFeed:
		return "feed " + model.Str(a.Url)
	case api.AddressTypeDynamic:
		return "dynamic"
	}
	return ""
}

func refreshed(a api.Address) bool {
	return a.Type == api.AddressTypeDns || a.Type == api.AddressTypeFeed
}

// Define sets the objects of the running configuration.
func (m *Manager) Define(defs []api.Address) {
	m.mu.Lock()
	m.defs = slices.Clone(defs)
	keep := map[string]*live{}
	for _, a := range defs {
		src := source(a)
		if src == "" {
			continue
		}
		l := m.objects[a.Name]
		if l == nil || l.source != src {
			l = &live{source: src}
		}
		l.next = time.Time{}
		keep[a.Name] = l
	}
	m.objects = keep
	m.save()
	m.mu.Unlock()
	m.poke()
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Resolve returns the contents of every object in defs, which may differ from
// the running ones while a draft is being checked.
func (m *Manager) Resolve(defs []api.Address) Contents {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.resolve(defs)
}

func (m *Manager) resolve(defs []api.Address) Contents {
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
		var rs []ipset.Range
		switch a.Type {
		case api.AddressTypeStatic:
			for _, v := range model.List(a.Values) {
				if r, err := ipset.Parse(v); err == nil {
					rs = append(rs, r)
				}
			}
		case api.AddressTypeGroup:
			for _, n := range model.List(a.Members) {
				rs = append(rs, get(n, depth+1)...)
			}
		default:
			if l := m.objects[name]; l != nil && l.source == source(a) {
				rs = slices.Clone(l.ranges)
				now := time.Now()
				for _, e := range l.dynamic {
					if r, err := ipset.Parse(e.Value); err == nil && (e.Expires == nil || e.Expires.After(now)) {
						rs = append(rs, r)
					}
				}
			}
		}
		rs = ipset.Merge(rs)
		out[name] = rs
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
	i := slices.IndexFunc(m.defs, func(a api.Address) bool { return a.Name == name })
	if i < 0 {
		m.mu.Unlock()
		return ErrNotFound
	}
	if m.defs[i].Type != api.AddressTypeDynamic {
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
	for _, a := range m.defs {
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
	for _, a := range m.defs {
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
	contents := m.resolve(m.defs)
	out := []api.ObjectStatus{}
	for _, a := range m.defs {
		if name != "" && a.Name != name {
			continue
		}
		rs := contents[a.Name]
		s := api.ObjectStatus{Name: a.Name, Type: string(a.Type), Count: len(rs), Entries: []string{}}
		for _, r := range rs[:min(len(rs), 1000)] {
			s.Entries = append(s.Entries, r.String())
		}
		if l := m.objects[a.Name]; l != nil {
			if !l.updated.IsZero() {
				s.Updated = &l.updated
			}
			if l.err != "" {
				s.Error = &l.err
			}
		}
		out = append(out, s)
	}
	return out
}

func (m *Manager) save() {
	all := map[string]saved{}
	for name, l := range m.objects {
		s := saved{Source: l.source, Dynamic: l.dynamic, Updated: l.updated}
		for _, r := range l.ranges {
			s.Ranges = append(s.Ranges, r.String())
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
	for _, a := range m.defs {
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
			rs, err := m.fetch(ctx, a)
			m.mu.Lock()
			defer m.mu.Unlock()
			l := m.objects[a.Name]
			if l == nil || l.source != source(a) {
				return
			}
			if err != nil {
				l.err = err.Error()
				l.next = time.Now().Add(retry)
				return
			}
			every := defaultFeedRefresh
			if a.Type == api.AddressTypeDns {
				every = defaultDNSRefresh
			}
			if r := model.Int(a.RefreshMinutes); r > 0 {
				every = time.Duration(r) * time.Minute
			}
			l.err, l.updated, l.next = "", time.Now(), time.Now().Add(every)
			if !slices.Equal(l.ranges, rs) {
				l.ranges = rs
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
	for _, a := range m.defs {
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
	if changed {
		m.save()
	}
	m.mu.Unlock()
	if changed {
		m.onChange()
	}
	return max(time.Until(next), 0) + 10*time.Millisecond
}

func (m *Manager) fetch(ctx context.Context, a api.Address) ([]ipset.Range, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, model.Str(a.Url), nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download failed: %s", resp.Status)
	}
	return parseFeed(resp.Body)
}

// parseFeed reads one entry per line. It ignores comments and whatever follows
// the first word, and refuses lists that are not address lists.
func parseFeed(r io.Reader) ([]ipset.Range, error) {
	lr := &io.LimitedReader{R: r, N: maxFeedBytes + 1}
	sc := bufio.NewScanner(lr)
	var rs []ipset.Range
	bad := 0
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		f := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '\r' })
		if len(f) == 0 {
			continue
		}
		e, err := ipset.Parse(f[0])
		if err != nil || e == ipset.FromPrefix(netip.PrefixFrom(e.From, 0)) {
			bad++
			continue
		}
		rs = append(rs, e)
		if len(rs) > maxFeedEntries {
			return nil, fmt.Errorf("the list has more than %d entries", maxFeedEntries)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("download failed: %w", err)
	}
	if lr.N <= 0 {
		return nil, fmt.Errorf("the list is larger than %d MB", maxFeedBytes>>20)
	}
	if len(rs) == 0 || bad > len(rs) {
		return nil, errors.New("the download is not a list of addresses")
	}
	return ipset.Merge(rs), nil
}
