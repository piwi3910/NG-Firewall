// Package report remembers what passed the firewall, for reports over days and
// months. It counts instead of keeping each connection, and its size is
// limited: the longer ago, the longer the steps.
package report

import (
	"cmp"
	"compress/gzip"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Field is one thing that is known about traffic.
type Field int

// The fields that are kept.
const (
	Device Field = iota
	User
	From
	To
	Policy
	App
	Site
	Host
	Port
	Country
	Direction
	Action
	Decryption
	Reason
	Service
	Status
	Detail
	Severity
	Kind
	fields
)

// The kinds of things that are counted.
const (
	Connections = "connection"
	Attacks     = "attack"
	Threats     = "threat"
	Requests    = "request"
)

// Others stands for many small values together.
const Others = "*"

// Key has a value for each field, empty where it is not known.
type Key [fields]string

// Count is how much there was. Sent and Received are seen from the device.
type Count struct{ Count, Blocked, Sent, Received int64 }

func (c *Count) add(o Count) {
	c.Count += o.Count
	c.Blocked += o.Blocked
	c.Sent += o.Sent
	c.Received += o.Received
}

func (c Count) weight() int64 { return c.Sent + c.Received + 1000*c.Count }

// numbered is a key with numbers in place of names, which takes less memory.
type numbered [fields]uint32

type row struct {
	Key numbered
	Count
}

// bucket has what was counted in one step.
type bucket struct {
	slot    int64
	names   []string // the first one is empty
	numbers map[string]uint32
	rows    map[numbered]*Count
	dirty   bool
}

func newBucket(slot int64) *bucket {
	return &bucket{slot: slot, names: []string{""}, numbers: map[string]uint32{"": 0}, rows: map[numbered]*Count{}}
}

func (b *bucket) number(s string) uint32 {
	n, ok := b.numbers[s]
	if !ok {
		n = uint32(len(b.names))
		b.names, b.numbers[s] = append(b.names, s), n
	}
	return n
}

func (b *bucket) add(k Key, c Count) {
	var n numbered
	for i, s := range k {
		n[i] = b.number(s)
	}
	r := b.rows[n]
	if r == nil {
		r = &Count{}
		b.rows[n] = r
	}
	r.add(c)
	b.dirty = true
}

// blur lists what is forgotten about the smallest rows, one after the other,
// until few enough are left.
var blur = [][]Field{{Host, Reason}, {Site, Port, Country, Detail}, {Device, User}, {App, Service, Status, Severity, Decryption}}

func (b *bucket) shrink(most int) *bucket {
	for _, fs := range blur {
		if len(b.rows) <= most {
			return b
		}
		type entry struct {
			k numbered
			c *Count
		}
		all := make([]entry, 0, len(b.rows))
		for k, c := range b.rows {
			all = append(all, entry{k, c})
		}
		slices.SortFunc(all, func(x, y entry) int { return cmp.Compare(y.c.weight(), x.c.weight()) })
		small := newBucket(b.slot)
		for i, e := range all {
			k := b.key(e.k)
			// Half stays as it is, so this does not happen again at once.
			if i >= most/2 {
				for _, f := range fs {
					if k[f] != "" {
						k[f] = Others
					}
				}
			}
			small.add(k, *e.c)
		}
		b = small
	}
	return b
}

func (b *bucket) key(n numbered) (k Key) {
	for i, x := range n {
		k[i] = b.names[x]
	}
	return k
}

// tier is one length of steps.
type tier struct {
	name string
	step int64 // seconds
	keep int64 // steps
	most int   // rows in a step
	host bool  // whether full names of servers are kept
}

const day = 24 * 3600

var tiers = []tier{{"short", 600, 6*24 + 6, 3000, true}, {"hour", 3600, 8 * 24, 6000, true}, {"day", day, 0, 20000, false}}

// DefaultDays is how long days are kept unless the configuration says so.
const DefaultDays = 90

// Store keeps the counts in dir.
type Store struct {
	dir string

	mu    sync.Mutex
	now   []*bucket // of each tier
	days  int64
	names map[string]Name
	fresh bool // names are not saved yet
}

// Open continues with what is in dir.
func Open(dir string) *Store {
	s := &Store{dir: dir, now: make([]*bucket, len(tiers)), days: DefaultDays}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		slog.Error("reports are only kept in memory", "error", err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, namesFile)); err == nil {
		_ = json.Unmarshal(b, &s.names)
	}
	if s.names == nil {
		s.names = map[string]Name{}
	}
	return s
}

const (
	namesFile = "names.json"
	maxNames  = 5000
)

// Name is what a device was called, and when it was there last.
type Name struct {
	Name string    `json:"name"`
	Last time.Time `json:"last"`
}

// Called remembers the name of a device for the time when it is gone.
func (s *Store) Called(device, name string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, known := s.names[device]
	if name == "" || old.Name == name && now.Sub(old.Last) < 24*time.Hour || !known && len(s.names) >= maxNames {
		return
	}
	s.names[device], s.fresh = Name{name, now}, true
}

// NameOf returns the last name of a device.
func (s *Store) NameOf(device string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.names[device].Name
}

func (s *Store) saveNames() {
	if !s.fresh {
		return
	}
	for d, n := range s.names {
		if time.Since(n.Last) > time.Duration(s.days)*24*time.Hour {
			delete(s.names, d)
		}
	}
	b, _ := json.Marshal(s.names)
	if err := os.WriteFile(filepath.Join(s.dir, namesFile), b, 0o640); err != nil {
		slog.Error("the names of devices are not saved", "error", err)
		return
	}
	s.fresh = false
}

// Keep sets for how many days counts are kept.
func (s *Store) Keep(days int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.days = int64(max(days, 1))
}

func (s *Store) path(t tier, slot int64) string {
	return filepath.Join(s.dir, fmt.Sprintf("%s-%d", t.name, slot))
}

// Add counts something that happened at the time at.
func (s *Store) Add(at time.Time, k Key, c Count) {
	for i, v := range k {
		if len(v) > 255 { // names come from strangers
			k[i] = strings.ToValidUTF8(v[:255], "")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, t := range tiers {
		slot := at.Unix() / t.step
		b := s.now[i]
		if b == nil || b.slot < slot {
			if b != nil {
				s.write(t, b)
			}
			b = s.load(t, slot)
			s.now[i] = b
			s.tidy(t, slot)
		} else if b.slot > slot && t.step < day {
			continue // the clock went back, or this comes too late
		}
		x := k
		if !t.host {
			x[Host] = ""
		}
		b.add(x, c)
		if len(b.rows) > 2*t.most {
			s.now[i] = b.shrink(t.most)
		}
	}
}

type file struct {
	Names []string
	Rows  []row
}

func (s *Store) load(t tier, slot int64) *bucket {
	b, err := s.read(t, slot)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("a part of the reports cannot be read", "error", err)
		}
		return newBucket(slot)
	}
	return b
}

func (s *Store) read(t tier, slot int64) (*bucket, error) {
	f, err := os.Open(s.path(t, slot))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	var x file
	if err := gob.NewDecoder(z).Decode(&x); err != nil {
		return nil, err
	}
	b := &bucket{slot: slot, names: x.Names, numbers: make(map[string]uint32, len(x.Names)), rows: make(map[numbered]*Count, len(x.Rows))}
	for i, n := range x.Names {
		b.numbers[n] = uint32(i)
	}
	if len(x.Names) == 0 || x.Names[0] != "" {
		return nil, errors.New("not a file with counts")
	}
	for i := range x.Rows {
		for _, n := range x.Rows[i].Key {
			if int(n) >= len(x.Names) {
				return nil, errors.New("not a file with counts")
			}
		}
		b.rows[x.Rows[i].Key] = &x.Rows[i].Count
	}
	return b, nil
}

func (s *Store) write(t tier, b *bucket) {
	if !b.dirty {
		return
	}
	if err := s.save(t, b.shrink(t.most)); err != nil {
		slog.Error("reports are not saved", "error", err)
		return
	}
	b.dirty = false
}

func (s *Store) save(t tier, b *bucket) error {
	x := file{Names: b.names, Rows: make([]row, 0, len(b.rows))}
	for k, c := range b.rows {
		x.Rows = append(x.Rows, row{k, *c})
	}
	f, err := os.CreateTemp(s.dir, ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	z := gzip.NewWriter(f)
	err = errors.Join(gob.NewEncoder(z).Encode(x), z.Close(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path(t, b.slot))
}

// Save writes everything that is new to disk.
func (s *Store) Save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, b := range s.now {
		if b != nil {
			s.write(tiers[i], b)
		}
	}
	s.saveNames()
}

func (s *Store) keeps(t tier) int64 {
	if t.keep == 0 {
		return s.days
	}
	// Whoever wants a day only does not want more of the other steps either.
	return min(t.keep, max(s.days*day/t.step, 1))
}

// slots lists the steps that are on disk, the oldest first.
func (s *Store) slots(t tier) []int64 {
	names, _ := os.ReadDir(s.dir)
	var out []int64
	for _, n := range names {
		if x, ok := strings.CutPrefix(n.Name(), t.name+"-"); ok {
			if slot, err := strconv.ParseInt(x, 10, 64); err == nil {
				out = append(out, slot)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *Store) tidy(t tier, now int64) {
	for _, slot := range s.slots(t) {
		if slot <= now-s.keeps(t) {
			_ = os.Remove(s.path(t, slot))
		}
	}
}

// Clear forgets everything.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now, s.names = make([]*bucket, len(tiers)), map[string]Name{}
	_ = os.Remove(filepath.Join(s.dir, namesFile))
	for _, t := range tiers {
		for _, slot := range s.slots(t) {
			_ = os.Remove(s.path(t, slot))
		}
	}
}
