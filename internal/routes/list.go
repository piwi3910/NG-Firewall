package routes

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/search"
)

// few is up to how many routes FRRouting is asked for all it knows. It takes
// a kilobyte of text for each.
const few = 5000

// Reader knows the routing tables of a configuration.
type Reader struct {
	Tables map[int]string // names of the tables that count
	Vrfs   []string
	FRR    Show // nil when no routing protocol is on
}

// Query picks routes. Zero values match everything.
type Query struct {
	Table, Protocol string
	Search, Sort    string
	Values          int // how many values of each field to count
	Offset, Limit   int
}

func contains(l []string, s string) bool { return slices.Contains(l, s) }

func family(r Route) string {
	if r.Destination.Addr().Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func state(r Route) string {
	switch {
	case r.Used:
		return "used"
	case !r.active():
		return "down"
	}
	return "candidate"
}

func some(n int) string {
	if n < 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func each(r Route, of func(Hop) string) []string {
	out := make([]string, len(r.Hops))
	for i, h := range r.Hops {
		out[i] = of(h)
	}
	return out
}

func gateway(h Hop) string {
	if !h.Gateway.IsValid() {
		return ""
	}
	return h.Gateway.String()
}

func first(r Route) Hop {
	if len(r.Hops) == 0 {
		return Hop{}
	}
	return r.Hops[0]
}

// fields are what a search can ask for.
var fields = map[string]func(r Route) []string{
	// The address too, so that a network finds what is inside of it.
	"destination": func(r Route) []string { return []string{r.Destination.String(), r.Destination.Addr().String()} },
	"gateway":     func(r Route) []string { return each(r, gateway) },
	"interface":   func(r Route) []string { return each(r, func(h Hop) string { return h.Interface }) },
	"protocol":    func(r Route) []string { return []string{r.Protocol} },
	"table":       func(r Route) []string { return []string{r.Table} },
	"metric":      func(r Route) []string { return []string{strconv.Itoa(r.Metric)} },
	"distance":    func(r Route) []string { return []string{some(r.Distance)} },
	"age":         func(r Route) []string { return []string{some(int(r.Age.Seconds()))} },
	"family":      func(r Route) []string { return []string{family(r)} },
	"state":       func(r Route) []string { return []string{state(r)} },
}

// counted are the fields with the same values again and again.
var counted = []string{"gateway", "interface", "protocol", "table", "family", "state"}

// last puts what is not known at the end, whatever the direction.
func last(a, b bool, n int, down bool) int {
	switch {
	case a && b:
		return 0
	case a:
		return 1
	case b:
		return -1
	case down:
		return -n
	}
	return n
}

// orders compare without making text of the values, because they see every route.
var orders = map[string]func(a, b Route, down bool) int{
	"destination": func(a, b Route, down bool) int {
		return last(false, false, byNetwork(a.Destination, b.Destination), down)
	},
	"gateway": func(a, b Route, down bool) int {
		x, y := first(a).Gateway, first(b).Gateway
		return last(!x.IsValid(), !y.IsValid(), x.Compare(y), down)
	},
	"interface": func(a, b Route, down bool) int {
		x, y := first(a).Interface, first(b).Interface
		return last(x == "", y == "", strings.Compare(x, y), down)
	},
	"protocol": func(a, b Route, down bool) int {
		return last(false, false, strings.Compare(a.Protocol, b.Protocol), down)
	},
	"table":  func(a, b Route, down bool) int { return last(false, false, byTable(a.Table, b.Table), down) },
	"metric": func(a, b Route, down bool) int { return last(false, false, cmp.Compare(a.Metric, b.Metric), down) },
	"distance": func(a, b Route, down bool) int {
		return last(a.Distance < 0, b.Distance < 0, cmp.Compare(a.Distance, b.Distance), down)
	},
	"age":   func(a, b Route, down bool) int { return last(a.Age < 0, b.Age < 0, cmp.Compare(a.Age, b.Age), down) },
	"state": func(a, b Route, down bool) int { return last(false, false, strings.Compare(state(a), state(b)), down) },
}

// Sorts reports whether routes can be sorted by s.
func Sorts(s string) bool {
	f, _ := search.Order(s)
	return s == "" || orders[f] != nil
}

func byNetwork(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// byTable puts the main table first.
func byTable(a, b string) int {
	if a == b {
		return 0
	}
	if a == "main" {
		return -1
	}
	if b == "main" {
		return 1
	}
	return strings.Compare(a, b)
}

// better comes first among routes to one network.
func better(a, b Route) int {
	use := func(r Route) int {
		if r.Used {
			return 0
		}
		return 1
	}
	return cmp.Or(cmp.Compare(use(a), use(b)), cmp.Compare(a.Distance, b.Distance), cmp.Compare(a.Metric, b.Metric), strings.Compare(a.Protocol, b.Protocol))
}

// list keeps the routes up to the end of the page that was asked for, and
// counts the others.
type list struct {
	q      Query
	words  search.Query
	by     func(a, b Route) int
	keep   int
	sorted int // that many of rows are in order, and no other belongs before the last of them
	rows   []Route
	total  int
	tables map[string]int
	values map[string]map[string]int
}

func newList(q Query) *list {
	l := &list{q: q, words: search.Parse(q.Search, func(f string) bool { return fields[f] != nil }), keep: q.Offset + q.Limit, tables: map[string]int{}}
	field, down := search.Order(q.Sort)
	order := orders[field]
	l.by = func(a, b Route) int {
		n := 0
		if order != nil {
			n = order(a, b, down)
		}
		return cmp.Or(n, byTable(a.Table, b.Table), byNetwork(a.Destination, b.Destination), better(a, b))
	}
	if q.Values > 0 {
		l.values = map[string]map[string]int{}
		for _, f := range counted {
			l.values[f] = map[string]int{}
		}
	}
	return l
}

func (l *list) match(r Route) bool {
	if l.q.Table != "" && l.q.Table != r.Table || l.q.Protocol != "" && l.q.Protocol != r.Protocol {
		return false
	}
	return l.words.Match(func(t search.Term) bool {
		if t.Field != "" {
			return slices.ContainsFunc(fields[t.Field](r), t.Is)
		}
		for _, f := range fields {
			if slices.ContainsFunc(f(r), t.In) {
				return true
			}
		}
		return false
	})
}

func (l *list) add(r Route) {
	l.tables[r.Table]++
	if !l.match(r) {
		return
	}
	l.total++
	for f, n := range l.values {
		if v := fields[f](r)[0]; v != "" {
			n[v]++
		}
	}
	// Most of a long table belongs behind the page.
	if l.sorted >= l.keep && l.by(r, l.rows[l.keep-1]) >= 0 {
		return
	}
	if l.rows = append(l.rows, r); len(l.rows) >= 2*l.keep+1000 {
		l.cut()
	}
}

func (l *list) cut() {
	slices.SortStableFunc(l.rows, l.by)
	l.rows = l.rows[:min(len(l.rows), l.keep)]
	l.sorted = len(l.rows)
}

// page returns what was asked for, in order.
func (l *list) page() []Route {
	l.cut()
	return l.rows[min(len(l.rows), l.q.Offset):]
}

// List returns one page of the routing tables.
func (r Reader) List(ctx context.Context, q Query) (api.RouteTable, error) {
	l := newList(q)
	var all []Route
	many := false
	err := kernel(ctx, r.Tables, func(x Route) {
		if many {
			l.add(x)
			return
		}
		if all = append(all, x); len(all) > few {
			many = true
			for _, x := range all {
				l.add(x)
			}
			all = nil
		}
	})
	if err != nil {
		return api.RouteTable{}, err
	}
	var page []Route
	if many {
		page = l.page()
		d := r.FRR.of(ctx, page, r.Vrfs)
		for i := range page {
			d.fill(&page[i])
		}
	} else {
		d := r.FRR.all(ctx)
		for _, x := range all {
			d.fill(&x)
			l.add(x)
		}
		for _, x := range d.candidates {
			l.add(x)
		}
		page = l.page()
	}
	out := api.RouteTable{Total: l.total, Routes: status(page), Complete: !many || r.FRR == nil, Tables: top(l.tables, 0)}
	slices.SortFunc(out.Tables, func(a, b api.EventCount) int { return byTable(a.Value, b.Value) })
	if l.values != nil {
		tops := []api.EventTop{}
		for _, f := range counted {
			tops = append(tops, api.EventTop{Field: f, Values: top(l.values[f], q.Values)})
		}
		out.Top = &tops
	}
	return out, nil
}

// top lists how often each value is there, the most frequent first.
func top(n map[string]int, most int) []api.EventCount {
	out := []api.EventCount{}
	for v, c := range n {
		out = append(out, api.EventCount{Value: v, Count: c})
	}
	slices.SortFunc(out, func(a, b api.EventCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Value, b.Value))
	})
	if most > 0 {
		out = out[:min(len(out), most)]
	}
	return out
}

func status(rs []Route) []api.RouteStatus {
	out := []api.RouteStatus{}
	for _, r := range rs {
		s := api.RouteStatus{Table: r.Table, Destination: r.Destination.String(), Protocol: r.Protocol, Used: r.Used, Hops: []api.RouteHop{}}
		if r.Metric != 0 || r.Distance >= 0 {
			s.Metric = &r.Metric
		}
		if r.Distance >= 0 {
			s.Distance = &r.Distance
		}
		if r.Age >= 0 {
			seconds := int64(r.Age.Seconds())
			s.AgeSeconds = &seconds
		}
		for _, h := range r.Hops {
			to := api.RouteHop{Active: h.Active}
			if g := gateway(h); g != "" {
				to.Gateway = &g
			}
			if h.Interface != "" {
				to.Interface = &h.Interface
			}
			s.Hops = append(s.Hops, to)
		}
		out = append(out, s)
	}
	return out
}

// Find tells which route an address takes, and which others lead to the same
// network. vrf is empty for the main table.
func (r Reader) Find(ctx context.Context, to netip.Addr, vrf string) (api.RouteFound, error) {
	out := api.RouteFound{Result: api.RouteFoundResultNone, Candidates: []api.RouteStatus{}}
	x, found, err := which(ctx, to, vrf, r.Tables)
	if err != nil || !found {
		return out, err
	}
	if x.local {
		out.Result = api.RouteFoundResultLocal
		return out, nil
	}
	var others []Route
	err = kernel(ctx, r.Tables, func(o Route) {
		if o.Table == x.Table && o.Destination == x.Destination && !(o.Used && o.Protocol == x.Protocol && o.Metric == x.Metric) {
			others = append(others, o)
		}
	})
	if err != nil {
		return out, err
	}
	d := r.FRR.of(ctx, []Route{x}, r.Vrfs)
	d.fill(&x)
	others = append(others, d.candidates...)
	slices.SortStableFunc(others, better)
	out.Result = api.RouteFoundResultRoute
	out.Route = &status([]Route{x})[0]
	out.Candidates = status(others)
	return out, nil
}

// Gateways lists the routers that routes of any table lead through.
func Gateways(ctx context.Context) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	_ = kernel(ctx, nil, func(r Route) {
		for _, h := range r.Hops {
			if h.Gateway.IsValid() {
				out[h.Gateway] = true
			}
		}
	})
	return out
}
