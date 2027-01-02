package traffic

import (
	"cmp"
	"slices"
	"strconv"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/search"
)

// Query says which events to return.
type Query struct {
	Kind   api.EventKind
	Part   api.LogPart
	Hide   api.LogPart // what the caller may not see
	Search string      // in the language of the package search
	// After and Before are numbers of events, which are not included.
	After, Before int64
	Since, Until  time.Time
	Limit         int
	// Sort is a field to sort by, with a minus in front for the largest first.
	// Empty gives the newest first.
	Sort string
}

// Sorts reports whether events can be sorted by s.
func Sorts(s string) bool {
	f, _ := search.Order(s)
	return s == "" || fields[f] != nil
}

func isField(f string) bool { return fields[f] != nil }

func matches(e api.Event) func(search.Term) bool {
	return func(t search.Term) bool {
		if t.Field == "" {
			return has(e, t)
		}
		return slices.ContainsFunc(fields[t.Field](e), t.Is)
	}
}

// fields are what a search can ask for. The first value is the one to show.
var fields = map[string]func(e api.Event) []string{
	"time":        func(e api.Event) []string { return []string{strconv.FormatInt(e.Time.Unix(), 10)} },
	"kind":        func(e api.Event) []string { return []string{string(e.Kind)} },
	"action":      actions,
	"policy":      func(e api.Event) []string { return []string{model.Str(e.Policy)} },
	"source":      func(e api.Event) []string { return []string{model.Str(e.Source)} },
	"destination": func(e api.Event) []string { return []string{model.Str(e.Destination)} },
	"address":     func(e api.Event) []string { return []string{model.Str(e.Source), model.Str(e.Destination)} },
	"port": func(e api.Event) []string {
		p := number(e.DestinationPort)
		if p == "" {
			return []string{""}
		}
		return []string{p, model.Str(e.Protocol) + " " + p} // reports write it like this
	},
	"direction": func(e api.Event) []string {
		if e.Direction == nil {
			return []string{""}
		}
		return []string{string(*e.Direction)}
	},
	"protocol":  func(e api.Event) []string { return []string{model.Str(e.Protocol), model.Str(e.Application)} },
	"app":       func(e api.Event) []string { return []string{model.Str(e.App)} },
	"in":        func(e api.Event) []string { return []string{model.Str(e.In)} },
	"out":       func(e api.Event) []string { return []string{model.Str(e.Out)} },
	"interface": func(e api.Event) []string { return []string{model.Str(e.In), model.Str(e.Out)} },
	"signature": func(e api.Event) []string { return []string{model.Str(e.SignatureId), model.Str(e.Signature)} },
	"severity": func(e api.Event) []string {
		if e.Severity == nil {
			return []string{""}
		}
		return []string{string(*e.Severity)}
	},
	"category":  func(e api.Event) []string { return []string{model.Str(e.Category)} },
	"server":    func(e api.Event) []string { return []string{model.Str(e.ServerName)} },
	"url":       func(e api.Event) []string { return []string{model.Str(e.Url)} },
	"service":   func(e api.Event) []string { return []string{model.Str(e.Service)} },
	"list":      func(e api.Event) []string { return []string{model.Str(e.List)} },
	"name":      func(e api.Event) []string { return []string{model.Str(e.Name)} },
	"event":     func(e api.Event) []string { return []string{model.Str(e.Event)} },
	"filetype":  func(e api.Event) []string { return []string{model.Str(e.FileType)} },
	"webfilter": func(e api.Event) []string { return []string{model.Str(e.WebFilter)} },
	"part":      func(e api.Event) []string { return []string{string(partOf(e))} },
	"level": func(e api.Event) []string {
		if e.Level == nil {
			return []string{""}
		}
		return []string{string(*e.Level)}
	},
	"limit": func(e api.Event) []string {
		if e.Limit == nil {
			return []string{""}
		}
		return []string{string(*e.Limit)}
	},
	"keyword":    func(e api.Event) []string { return []string{model.Str(e.Keyword)} },
	"device":     func(e api.Event) []string { return []string{model.Str(e.DeviceName), model.Str(e.Device)} },
	"user":       func(e api.Event) []string { return []string{model.Str(e.User)} },
	"country":    func(e api.Event) []string { return []string{model.Str(e.Country)} },
	"site":       func(e api.Event) []string { return []string{model.Str(e.Site)} },
	"from":       func(e api.Event) []string { return []string{model.Str(e.From)} },
	"to":         func(e api.Event) []string { return []string{model.Str(e.To)} },
	"decryption": func(e api.Event) []string { return []string{result(e)} },
}

func number(p *int) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(*p)
}

// blocked says whether the traffic was stopped, whoever did it.
func blocked(e api.Event) bool {
	return e.Action != nil && slices.Contains([]api.EventAction{api.EventActionDeny, api.EventActionReject, api.EventActionBlock}, *e.Action)
}

func actions(e api.Event) []string {
	if blocked(e) {
		return []string{action(e), "blocked"}
	}
	return []string{action(e)}
}

// each calls f for the events that match, the newest first, until it returns false.
func (l *Log) each(q Query, f func(api.Event) bool) {
	words := search.Parse(q.Search, isField)
	l.mu.Lock()
	// Events are never changed, and adding does not touch the part we see.
	list := l.list[:len(l.list):len(l.list)]
	l.mu.Unlock()
	for _, e := range slices.Backward(list) {
		if e.Id <= q.After {
			return
		}
		if q.Before != 0 && e.Id >= q.Before || q.Kind != "" && e.Kind != q.Kind || q.Part != "" && partOf(e) != q.Part || q.Hide != "" && partOf(e) == q.Hide || !q.Until.IsZero() && !e.Time.Before(q.Until) || e.Time.Before(q.Since) ||
			!words.Match(matches(e)) {
			continue
		}
		if !f(e) {
			return
		}
	}
}

// Each calls f for the events that match, the newest first, until it returns false.
// It pays no attention to the limit and the order.
func (l *Log) Each(q Query, f func(api.Event) bool) { l.each(q, f) }

// Forgot is the time before which entries are no longer in memory. It is zero while
// nothing was left out.
func (l *Log) Forgot() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.list) == 0 || l.list[0].Id <= 1 {
		return time.Time{}
	}
	return l.list[0].Time
}

// Find returns events, the newest first unless the query says otherwise.
func (l *Log) Find(q Query) []api.Event {
	out := []api.Event{}
	if q.Limit <= 0 {
		return out
	}
	if q.Sort != "" && q.Sort != "-time" {
		return l.sorted(q)
	}
	l.each(q, func(e api.Event) bool {
		out = append(out, e)
		return len(out) < q.Limit
	})
	return out
}

// sorted looks at all that match, and not only the newest.
func (l *Log) sorted(q Query) []api.Event {
	type row struct {
		e api.Event
		v string
	}
	name, down := search.Order(q.Sort)
	value := fields[name]
	var all []row
	l.each(q, func(e api.Event) bool {
		v := value(e)
		all = append(all, row{e, cmp.Or(v...)})
		return true
	})
	if name == "time" {
		slices.Reverse(all)
	} else {
		slices.SortStableFunc(all, func(a, b row) int { return search.Compare(a.v, b.v, down) })
	}
	out := make([]api.Event, 0, min(len(all), q.Limit))
	for _, r := range all[:min(len(all), q.Limit)] {
		out = append(out, r.e)
	}
	return out
}

const (
	bars     = 60 // at most, in a summary
	topCount = 8
)

// tops are the fields whose values a summary counts.
var tops = []string{"action", "keyword", "device", "user", "site", "app", "source", "destination", "port", "protocol", "policy", "kind", "signature",
	"severity", "category", "country", "from", "to", "in", "out", "server", "service", "list", "webfilter", "filetype", "decryption", "event", "name", "part", "level"}

// steps are widths of a bar that people can read.
var steps = []time.Duration{time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute,
	time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour}

// Summary counts the events that match, over time and by what they have in common.
// It gives at most values of each, or a few when that is zero.
func (l *Log) Summary(q Query, values int, now time.Time) api.EventSummary {
	var found []api.Event
	l.each(q, func(e api.Event) bool {
		found = append(found, e)
		return true
	})
	from, to := q.Since, q.Until
	if to.IsZero() || to.After(now) {
		to = now
	}
	l.mu.Lock()
	if len(l.list) > 0 && l.list[0].Time.After(from) {
		from = l.list[0].Time // nothing is known of the time before
	}
	l.mu.Unlock()
	if from.IsZero() || !from.Before(to) {
		from = to.Add(-time.Minute)
	}
	step := steps[len(steps)-1]
	for _, s := range steps {
		if to.Sub(from.Truncate(s)) <= bars*s {
			step = s
			break
		}
	}
	from = from.Truncate(step)
	out := api.EventSummary{Total: len(found), From: from.UTC(), StepSeconds: int(step.Seconds()), Bars: make([]api.EventBar, min(int(to.Sub(from)/step)+1, 10*bars))}
	counts := make([]map[string]int, len(tops))
	for i := range counts {
		counts[i] = map[string]int{}
	}
	for _, e := range found {
		if i := int(e.Time.Sub(from) / step); e.Time.Before(from) || i >= len(out.Bars) {
			// The clock was set back.
		} else if b := &out.Bars[i]; blocked(e) {
			b.Blocked++
		} else if e.Action != nil && *e.Action == api.EventActionAllow {
			b.Allowed++
		} else {
			b.Other++
		}
		for i, k := range tops {
			if v := fields[k](e)[0]; v != "" {
				counts[i][v]++
			} else if k == "policy" && (e.Kind == api.EventKindPolicy || e.Kind == api.EventKindConnection) {
				counts[i][search.None]++
			}
		}
	}
	for i, k := range tops {
		t := api.EventTop{Field: k, Values: []api.EventCount{}}
		for v, n := range counts[i] {
			t.Values = append(t.Values, api.EventCount{Value: v, Count: n})
		}
		slices.SortFunc(t.Values, func(a, b api.EventCount) int {
			return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Value, b.Value))
		})
		if n := cmp.Or(values, topCount); len(t.Values) > n {
			t.Values = t.Values[:n]
		}
		if k == "signature" {
			for j := range t.Values {
				v := &t.Values[j]
				i := slices.IndexFunc(found, func(e api.Event) bool { return model.Str(e.SignatureId) == v.Value })
				if i >= 0 {
					v.Label = found[i].Signature
				}
			}
		}
		out.Top = append(out.Top, t)
	}
	return out
}

// Matches returns the check whether an event fits a search.
func Matches(text string) func(api.Event) bool {
	words := search.Parse(text, isField)
	return func(e api.Event) bool { return words.Match(matches(e)) }
}
