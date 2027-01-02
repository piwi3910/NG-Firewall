package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/search"
)

// span is what a range is made of.
type span struct {
	tier  int
	slots int64
}

var spans = map[string]span{
	"hour": {0, 6}, "day": {0, 144}, "week": {1, 168}, "month": {2, 31}, "quarter": {2, 92}, "year": {2, 366},
}

// Names are the fields as a search calls them.
var Names = map[string]Field{
	"device": Device, "user": User, "from": From, "to": To, "policy": Policy, "app": App, "site": Site, "host": Host, "port": Port,
	"country": Country, "direction": Direction, "action": Action, "decryption": Decryption, "reason": Reason, "service": Service,
	"status": Status, "detail": Detail, "severity": Severity, "category": category,
}

// category is not kept, but follows from the app.
const category = fields

// Query says what to count.
type Query struct {
	Range  string
	Kind   string
	Search string
	By     []string // fields that are joined with + count together
	Limit  int
	// Sort is how to sort the first list: one of Sorts, with a minus in front
	// for the largest first. Empty puts the most traffic first.
	Sort string
	// Label gives the name that people see, to sort by it.
	Label func(by, key string) string
	// Category tells to which category an app belongs.
	Category func(app string) string
}

var sorts = map[string]func(a, b Row) int{
	"traffic":  func(a, b Row) int { return cmp.Compare(a.Sent+a.Received, b.Sent+b.Received) },
	"sent":     func(a, b Row) int { return cmp.Compare(a.Sent, b.Sent) },
	"received": func(a, b Row) int { return cmp.Compare(a.Received, b.Received) },
	"count":    func(a, b Row) int { return cmp.Compare(a.Count.Count, b.Count.Count) },
	"blocked":  func(a, b Row) int { return cmp.Compare(a.Blocked, b.Blocked) },
	"devices":  func(a, b Row) int { return cmp.Compare(a.Devices, b.Devices) },
	"first":    func(a, b Row) int { return a.First.Compare(b.First) },
	"last":     func(a, b Row) int { return a.Last.Compare(b.Last) },
}

// Sorts reports whether a list can be sorted by s.
func Sorts(s string) bool {
	f, _ := search.Order(s)
	return s == "" || f == "name" || sorts[f] != nil
}

// order sorts a list the way a query asks for.
func (q Query) order(l List) {
	name, down := search.Order(q.Sort)
	if name == "name" {
		shown := make(map[string]string, len(l.Rows))
		for _, r := range l.Rows {
			shown[r.Key] = r.Key
			if q.Label != nil {
				shown[r.Key] = cmp.Or(q.Label(l.By, r.Key), r.Key)
			}
		}
		slices.SortStableFunc(l.Rows, func(a, b Row) int { return search.Compare(shown[a.Key], shown[b.Key], down) })
	} else if f := sorts[name]; f != nil {
		slices.SortStableFunc(l.Rows, func(a, b Row) int {
			if down {
				return f(b, a)
			}
			return f(a, b)
		})
	}
}

// Between separates the values of fields that count together.
const Between = "\t"

// Row is one value with its count.
type Row struct {
	Key string
	Count
	Devices     int
	First, Last time.Time
}

// List has the largest values of a field.
type List struct {
	By    string
	Total int
	Rows  []Row
}

// Result is a report.
type Result struct {
	From, Until time.Time
	Step        time.Duration
	Total       Count
	Bars        []Count
	Lists       []List
}

// answers remembers what a word says about the names of a bucket, because the
// same name is in many rows.
type answers struct {
	term  search.Term
	known []int8
}

func (a *answers) match(n uint32, v func() string) bool {
	if a.known[n] == 0 {
		a.known[n] = 1
		if a.term.Is(v()) {
			a.known[n] = 2
		}
	}
	return a.known[n] == 2
}

type sum struct {
	Count
	devices     map[string]bool
	first, last int64
}

// Read makes a report about the time until now.
func (s *Store) Read(q Query, now time.Time) Result {
	sp, ok := spans[q.Range]
	if !ok {
		sp = spans["day"]
	}
	t := tiers[sp.tier]
	last := now.Unix() / t.step
	first := last - sp.slots + 1
	out := Result{From: time.Unix(first*t.step, 0).UTC(), Until: now.UTC(), Step: time.Duration(t.step) * time.Second, Bars: make([]Count, sp.slots)}
	if q.Kind == "" {
		q.Kind = Connections
	}
	var by [][]Field
	var sums []map[string]*sum
	for _, b := range q.By {
		var fs []Field
		for _, n := range strings.Split(b, "+") {
			if f, ok := Names[n]; ok {
				fs = append(fs, f)
			}
		}
		by, sums = append(by, fs), append(sums, map[string]*sum{})
		out.Lists = append(out.Lists, List{By: b})
	}
	words := search.Parse(q.Search, func(f string) bool { _, ok := Names[f]; return ok })
	names := s.allNames()
	categories := map[string]string{}
	value := func(k Key, f Field) string {
		if f != category {
			return k[f]
		}
		app := k[App]
		c, ok := categories[app]
		if !ok && app != "" && app != Others && q.Category != nil {
			c = q.Category(app)
			categories[app] = c
		}
		return c
	}
	for slot := first; slot <= last; slot++ {
		b, held := s.at(sp.tier, slot)
		if b == nil {
			continue
		}
		known := make([]answers, len(words.Terms))
		for i, t := range words.Terms {
			known[i] = answers{t, make([]int8, len(b.names))}
		}
		for n, c := range b.rows {
			if b.names[n[Kind]] != q.Kind {
				continue
			}
			k := b.key(n)
			if !words.Match(func(t search.Term) bool { return known[t.N].find(n, k, value, names) }) {
				continue
			}
			out.Total.add(*c)
			out.Bars[slot-first].add(*c)
			for i, fs := range by {
				v := value(k, fs[0])
				for _, f := range fs[1:] {
					v += Between + value(k, f)
				}
				x := sums[i][v]
				if x == nil {
					x = &sum{devices: map[string]bool{}, first: slot}
					sums[i][v] = x
				}
				x.add(*c)
				x.last = slot
				if d := k[Device]; d != "" && len(x.devices) < 1000 {
					x.devices[d] = true
				}
			}
		}
		if held {
			s.mu.Unlock()
		}
	}
	for i := range out.Lists {
		out.Lists[i].Total = len(sums[i])
		for v, x := range sums[i] {
			out.Lists[i].Rows = append(out.Lists[i].Rows, Row{
				Key: v, Count: x.Count, Devices: len(x.devices),
				First: time.Unix(x.first*t.step, 0).UTC(), Last: time.Unix(min((x.last+1)*t.step, now.Unix()), 0).UTC(),
			})
		}
		slices.SortFunc(out.Lists[i].Rows, func(a, b Row) int {
			return cmp.Or(cmp.Compare(b.Sent+b.Received, a.Sent+a.Received), cmp.Compare(b.Count.Count, a.Count.Count), cmp.Compare(a.Key, b.Key))
		})
		if i == 0 {
			q.order(out.Lists[i])
		}
		if q.Limit > 0 && len(out.Lists[i].Rows) > q.Limit {
			out.Lists[i].Rows = out.Lists[i].Rows[:q.Limit]
		}
	}
	return out
}

func (a answers) find(n numbered, k Key, value func(Key, Field) string, names map[string]string) bool {
	if a.term.Field == "" {
		return a.term.In(names[k[Device]]) || slices.ContainsFunc(k[:Kind], a.term.In)
	}
	f := Names[a.term.Field]
	switch f {
	case Device:
		if d := names[k[Device]]; d != "" && a.term.Is(d) {
			return true
		}
	case category:
		return a.term.Is(value(k, category))
	}
	return a.match(n[f], func() string { return k[f] })
}

// allNames returns the names of devices in small letters.
func (s *Store) allNames() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.names))
	for d, n := range s.names {
		out[d] = strings.ToLower(n.Name)
	}
	return out
}

// at returns a step. When held, it is the one that is being filled, and the
// caller has to unlock the store.
func (s *Store) at(tier int, slot int64) (b *bucket, held bool) {
	s.mu.Lock()
	if b := s.now[tier]; b != nil && b.slot == slot {
		return b, true
	}
	s.mu.Unlock()
	b, err := s.read(tiers[tier], slot)
	if err != nil {
		return nil, false
	}
	return b, false
}

// Since returns when the oldest record begins.
func (s *Store) Since() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	oldest := int64(0)
	for i, t := range tiers {
		slots := s.slots(t)
		if b := s.now[i]; b != nil {
			slots = append(slots, b.slot)
		}
		if len(slots) > 0 {
			// A long step begins before the first record in it.
			if at := slices.Min(slots) * t.step; oldest == 0 || at < oldest && oldest-at > t.step {
				oldest = at
			}
		}
	}
	return time.Unix(oldest, 0).UTC(), oldest != 0
}

// Each calls f for everything that was counted in a range, the oldest step
// first. at is when the step began.
func (s *Store) Each(span string, now time.Time, f func(at time.Time, k Key, c Count)) {
	sp := spans[span]
	t := tiers[sp.tier]
	last := now.Unix() / t.step
	for slot := last - sp.slots + 1; slot <= last; slot++ {
		b, held := s.at(sp.tier, slot)
		if b == nil {
			continue
		}
		type entry struct {
			k Key
			c Count
		}
		all := make([]entry, 0, len(b.rows))
		for n, c := range b.rows {
			all = append(all, entry{b.key(n), *c})
		}
		if held {
			s.mu.Unlock()
		}
		for _, e := range all {
			f(time.Unix(slot*t.step, 0), e.k, e.c)
		}
	}
}
