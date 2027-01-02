package alert

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

// LogEvent is the kind of a message about entries of the log.
const LogEvent = "log"

// rule is a notification rule that is ready to use.
type rule struct {
	api.NotificationRule
	events []api.AlertKind
	log    func(api.Event) bool // nil for a rule about events
	count  int
	within time.Duration
	quiet  time.Duration
}

// hit is something that a rule looks for.
type hit struct {
	rule  string
	at    time.Time
	event *event     // of the firewall
	entry *api.Event // or of the log
}

// tally is what a rule saw. Only watchRules uses it.
type tally struct {
	times []time.Time // since the last message, not older than the rule wants
	quiet time.Time   // no message before
	held  int         // hits since the last message
	since time.Time
	last  hit
}

// follow uses these rules from now on. m.mu is held.
func (m *Manager) follow(l []api.NotificationRule) {
	old := *m.rules.Load()
	out := []rule{}
	for _, x := range l {
		if model.Bool(x.Disabled) {
			continue
		}
		r := rule{NotificationRule: x, events: model.List(x.Events), count: 1, within: 10 * time.Minute}
		if x.Count != nil {
			r.count = *x.Count
		}
		if x.Minutes != nil {
			r.within = time.Duration(*x.Minutes) * time.Minute
		}
		if s := model.Str(x.Log); s != "" {
			r.quiet = 10 * time.Minute
			if i := slices.IndexFunc(old, func(o rule) bool { return o.Name == x.Name && model.Str(o.Log) == s && o.log != nil }); i >= 0 {
				r.log = old[i].log
			} else {
				r.log = traffic.Matches(s)
				// What services say is a lot, so only rules that ask for it get it.
				if fits := r.log; !strings.Contains(s, "part:") && !strings.Contains(s, "kind:service") {
					r.log = func(e api.Event) bool { return e.Kind != api.EventKindService && fits(e) }
				}
			}
		}
		if x.QuietMinutes != nil {
			r.quiet = time.Duration(*x.QuietMinutes) * time.Minute
		}
		out = append(out, r)
	}
	m.rules.Store(&out)
}

// Seen takes an entry of the log. It returns quickly, as there can be
// thousands in a second.
func (m *Manager) Seen(e api.Event) {
	for _, r := range *m.rules.Load() {
		if r.log != nil && r.log(e) {
			m.hit(hit{rule: r.Name, entry: &e, at: e.Time})
		}
	}
}

// hit passes h on. In a flood some are lost, but the message still comes.
func (m *Manager) hit(h hit) {
	select {
	case m.hits <- h:
	default:
	}
}

// watchRules counts hits and sends messages when a rule says so.
func (m *Manager) watchRules(ctx context.Context) {
	tallies := map[string]*tally{}
	for {
		wait := time.Hour
		for name, t := range tallies {
			if r := m.rule(name); r == nil {
				delete(tallies, name)
			} else if t.enough(*r) {
				wait = min(wait, max(0, time.Until(t.quiet)))
			}
		}
		select {
		case <-ctx.Done():
			return
		case h := <-m.hits:
			t := tallies[h.rule]
			if t == nil {
				t = &tally{}
				tallies[h.rule] = t
			}
			if r := m.rule(h.rule); r != nil && m.holds(r.During, h.at) {
				t.add(h, *r)
				m.judge(ctx, *r, t)
			}
		case <-time.After(wait):
			for name, t := range tallies {
				if r := m.rule(name); r != nil {
					m.judge(ctx, *r, t)
				}
			}
		}
	}
}

func (m *Manager) rule(name string) *rule {
	l := *m.rules.Load()
	if i := slices.IndexFunc(l, func(r rule) bool { return r.Name == name }); i >= 0 {
		return &l[i]
	}
	return nil
}

func (t *tally) add(h hit, r rule) {
	if r.count > 1 && h.at.Sub(t.last.at) > r.within {
		t.held, t.times = 0, nil // what was before never belongs to a message with this one
	}
	if t.held == 0 {
		t.since = h.at
	}
	t.held++
	t.last = h
	t.times = append(t.times, h.at)
	t.times = t.times[max(0, len(t.times)-r.count):]
}

// enough reports whether the last hits came close enough together.
func (t *tally) enough(r rule) bool {
	return len(t.times) >= r.count && t.last.at.Sub(t.times[len(t.times)-r.count]) <= r.within
}

// judge sends a message when there is enough to tell and the time for it has come.
func (m *Manager) judge(ctx context.Context, r rule, t *tally) {
	if t.enough(r) && !time.Now().Before(t.quiet) {
		m.fire(ctx, r, *t)
		*t = tally{quiet: time.Now().Add(r.quiet)}
	}
}

// fire sends the message of a rule.
func (m *Manager) fire(ctx context.Context, r rule, t tally) {
	h := t.last
	intro := model.Str(r.Text)
	var msg api.AlertEvent
	if h.event != nil {
		m.mu.Lock()
		msg = h.event.AlertEvent
		m.mu.Unlock()
	} else {
		msg = api.AlertEvent{Time: h.at, Event: LogEvent, Message: m.describe(ctx, *h.entry), Name: h.entry.Name}
		if intro == "" {
			intro = r.Name
		}
	}
	msg.Rule = &r.Name
	msg.Error, msg.SentTo = nil, nil
	if t.held > 1 {
		if intro == "" {
			intro = r.Name
		}
		msg.Message = fmt.Sprintf("%s: %d times in %s. The last: %s", intro, t.held, span(h.at.Sub(t.since)), msg.Message)
	} else if intro != "" {
		msg.Message = intro + ": " + msg.Message
	}
	if r.Importance != nil {
		msg.Importance = model.Ptr(api.AlertEventImportance(*r.Importance))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := h.event
	if e == nil || t.held > 1 {
		e = &event{msg}
		m.keep(e)
	} else {
		e.Rule = &r.Name
	}
	for _, to := range model.List(r.To) {
		// Who gets every such event has this one already.
		if a := m.target(to); a != nil && model.Holds(m.c, a.During, time.Now()) && (h.event == nil || t.held > 1 || !wants(*a, msg.Event)) {
			m.queue = append(m.queue, &delivery{target: to, event: e, text: msg})
		}
	}
	m.wake()
}

func span(d time.Duration) string {
	if d < time.Minute {
		return "a minute"
	}
	if d > 2*time.Hour {
		return strconv.Itoa(int(d.Round(time.Hour).Hours())) + " hours"
	}
	return strconv.Itoa(int(max(2, d.Round(time.Minute).Minutes()))) + " minutes"
}

// describe puts an entry of the log in words.
func (m *Manager) describe(ctx context.Context, e api.Event) string {
	if s := model.Str(e.Text); s != "" {
		return s
	}
	named := func(a string) string {
		if m.Device == nil || a == "" {
			return a
		}
		if n := m.Device(ctx, a); n != "" && n != a {
			return n + " (" + a + ")"
		}
		return a
	}
	var out []string
	add := func(before string, s string) {
		if s != "" {
			out = append(out, before+s)
		}
	}
	if e.Action != nil {
		out = append(out, map[api.EventAction]string{api.EventActionAllow: "allowed", api.EventActionAlert: "noticed"}[*e.Action])
		if out[0] == "" {
			out[0] = "blocked"
		}
	}
	if s := model.Str(e.Signature); s != "" {
		add("", strconv.Quote(s))
	}
	add("from ", named(model.Str(e.Source)))
	to := named(model.Str(e.Destination))
	if s := model.Str(e.ServerName); s != "" {
		to = s
	}
	add("to ", to)
	if e.DestinationPort != nil {
		add("port ", strconv.Itoa(*e.DestinationPort))
	}
	add("request ", model.Str(e.Request))
	add("service ", model.Str(e.Service))
	add("app ", model.Str(e.App))
	add("policy ", model.Str(e.Policy))
	add("list ", model.Str(e.List))
	return strings.Join(out, " ")
}
