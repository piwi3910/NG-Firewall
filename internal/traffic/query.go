package traffic

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

// Query says which events to return.
type Query struct {
	Kind api.EventKind
	// Search has words that an event must all have, in any place. A word such
	// as policy:guest asks for one field, and - in front of a word leaves out
	// what has it.
	Search string
	// After and Before are numbers of events, which are not included.
	After, Before int64
	Since, Until  time.Time
	Limit         int
}

// None is what a search calls a field without a value.
const None = "none"

// fields are what a search can ask for. The first value is the one to show.
var fields = map[string]func(e api.Event) []string{
	"kind":        func(e api.Event) []string { return []string{string(e.Kind)} },
	"action":      actions,
	"policy":      func(e api.Event) []string { return []string{model.Str(e.Policy)} },
	"source":      func(e api.Event) []string { return []string{model.Str(e.Source)} },
	"destination": func(e api.Event) []string { return []string{model.Str(e.Destination)} },
	"address":     func(e api.Event) []string { return []string{model.Str(e.Source), model.Str(e.Destination)} },
	"port":        func(e api.Event) []string { return []string{number(e.DestinationPort)} },
	"protocol":    func(e api.Event) []string { return []string{model.Str(e.Protocol), model.Str(e.Application)} },
	"app":         func(e api.Event) []string { return []string{model.Str(e.App)} },
	"in":          func(e api.Event) []string { return []string{model.Str(e.In)} },
	"out":         func(e api.Event) []string { return []string{model.Str(e.Out)} },
	"interface":   func(e api.Event) []string { return []string{model.Str(e.In), model.Str(e.Out)} },
	"signature":   func(e api.Event) []string { return []string{model.Str(e.SignatureId), model.Str(e.Signature)} },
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
	"webfilter": func(e api.Event) []string { return []string{model.Str(e.WebFilter)} },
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

// term is one word of a search.
type term struct {
	not   bool
	field func(api.Event) []string // nil looks everywhere
	word  string                   // in small letters
	net   netip.Prefix             // set when the word is an address or a network
}

// split separates words at spaces outside of quotation marks.
func split(s string) []string {
	var out []string
	var w strings.Builder
	quoted, some := false, false
	for _, r := range s {
		switch {
		case r == '"':
			quoted, some = !quoted, true
		case r == ' ' && !quoted:
			if some {
				out = append(out, w.String())
			}
			w.Reset()
			some = false
		default:
			w.WriteRune(r)
			some = true
		}
	}
	if some {
		out = append(out, w.String())
	}
	return out
}

func parseSearch(s string) []term {
	var out []term
	for _, w := range split(strings.ToLower(s)) {
		var t term
		if rest, ok := strings.CutPrefix(w, "-"); ok && rest != "" {
			t.not, w = true, rest
		}
		// An IPv6 address also has colons, but does not begin with one of the names.
		if k, v, ok := strings.Cut(w, ":"); ok && fields[k] != nil && v != "" {
			t.field, w = fields[k], v
			if p, err := netip.ParsePrefix(v); err == nil {
				t.net = p.Masked()
			} else if a, err := netip.ParseAddr(v); err == nil {
				t.net = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if t.word = w; w != "" {
			out = append(out, t)
		}
	}
	return out
}

func (t term) match(e api.Event) bool {
	if t.field == nil {
		return has(e, t.word) != t.not
	}
	return slices.ContainsFunc(t.field(e), func(v string) bool {
		v = strings.ToLower(v)
		if v == "" {
			return t.word == None
		}
		if t.net.IsValid() {
			a, err := netip.ParseAddr(v)
			return err == nil && t.net.Contains(a)
		}
		if head, ok := strings.CutSuffix(t.word, "*"); ok {
			return strings.HasPrefix(v, head)
		}
		return v == t.word
	}) != t.not
}

// each calls f for the events that match, the newest first, until it returns false.
func (l *Log) each(q Query, f func(api.Event) bool) {
	terms := parseSearch(q.Search)
	l.mu.Lock()
	// Events are never changed, and adding does not touch the part we see.
	list := l.list[:len(l.list):len(l.list)]
	l.mu.Unlock()
	for _, e := range slices.Backward(list) {
		if e.Id <= q.After {
			return
		}
		if q.Before != 0 && e.Id >= q.Before || q.Kind != "" && e.Kind != q.Kind || !q.Until.IsZero() && !e.Time.Before(q.Until) || e.Time.Before(q.Since) ||
			slices.ContainsFunc(terms, func(t term) bool { return !t.match(e) }) {
			continue
		}
		if !f(e) {
			return
		}
	}
}

// Find returns events, newest first.
func (l *Log) Find(q Query) []api.Event {
	out := []api.Event{}
	if q.Limit <= 0 {
		return out
	}
	l.each(q, func(e api.Event) bool {
		out = append(out, e)
		return len(out) < q.Limit
	})
	return out
}

const (
	bars     = 60 // at most, in a summary
	topCount = 8
)

// steps are widths of a bar that people can read.
var steps = []time.Duration{time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute,
	time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour}

// Summary counts the events that match, over time and by what they have in common.
func (l *Log) Summary(q Query, now time.Time) api.EventSummary {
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
	tops := []string{"action", "keyword", "device", "user", "site", "app", "source", "destination", "port", "policy", "kind", "signature"}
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
			} else if k == "policy" && e.Kind == api.EventKindPolicy {
				counts[i][None]++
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
		if len(t.Values) > topCount {
			t.Values = t.Values[:topCount]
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
func Matches(search string) func(api.Event) bool {
	terms := parseSearch(search)
	return func(e api.Event) bool { return !slices.ContainsFunc(terms, func(t term) bool { return !t.match(e) }) }
}
