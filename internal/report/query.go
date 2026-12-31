package report

import (
	"cmp"
	"slices"
	"strings"
	"time"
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
	// Category tells to which category an app belongs.
	Category func(app string) string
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

type term struct {
	not   bool
	field Field
	word  string
}

// words separates words at spaces outside of quotation marks.
func words(s string) []string {
	var out []string
	var w strings.Builder
	quoted, some := false, false
	end := func() {
		if some {
			out = append(out, w.String())
		}
		w.Reset()
		some = false
	}
	for _, r := range s {
		if r == '"' {
			quoted, some = !quoted, true
		} else if r == ' ' && !quoted {
			end()
		} else {
			w.WriteRune(r)
			some = true
		}
	}
	end()
	return out
}

const anywhere = Field(-1)

func parse(search string) []term {
	var out []term
	for _, w := range words(strings.ToLower(search)) {
		t := term{field: anywhere}
		if rest, ok := strings.CutPrefix(w, "-"); ok && rest != "" {
			t.not, w = true, rest
		}
		if k, v, ok := strings.Cut(w, ":"); ok {
			if f, known := Names[k]; known && v != "" {
				t.field, w = f, v
			}
		}
		if t.word = w; w != "" {
			out = append(out, t)
		}
	}
	return out
}

// None is what a search calls a value that is not known.
const None = "none"

func (t term) match(v string) bool {
	v = strings.ToLower(v)
	if v == "" {
		return t.word == None
	}
	if head, ok := strings.CutSuffix(t.word, "*"); ok && head != "" {
		return strings.HasPrefix(v, head)
	}
	return v == t.word
}

// answers remembers what a word says about the names of a bucket, because the
// same name is in many rows.
type answers struct {
	term
	known []int8
}

func (a *answers) match(n uint32, v func() string) bool {
	if a.known[n] == 0 {
		a.known[n] = 1
		if a.term.match(v()) {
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
	terms := parse(q.Search)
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
		known := make([]answers, len(terms))
		for i, t := range terms {
			known[i] = answers{t, make([]int8, len(b.names))}
		}
		for n, c := range b.rows {
			if b.names[n[Kind]] != q.Kind {
				continue
			}
			k := b.key(n)
			if slices.ContainsFunc(known, func(a answers) bool { return a.find(n, k, value, names) == a.not }) {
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
		if q.Limit > 0 && len(out.Lists[i].Rows) > q.Limit {
			out.Lists[i].Rows = out.Lists[i].Rows[:q.Limit]
		}
	}
	return out
}

func (a answers) find(n numbered, k Key, value func(Key, Field) string, names map[string]string) bool {
	switch a.field {
	case anywhere:
		return strings.Contains(names[k[Device]], a.word) || slices.ContainsFunc(k[:Kind], func(v string) bool { return strings.Contains(strings.ToLower(v), a.word) })
	case Device:
		if d := names[k[Device]]; d != "" && a.term.match(d) {
			return true
		}
	case category:
		return a.term.match(value(k, category))
	}
	return a.match(n[a.field], func() string { return k[a.field] })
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
