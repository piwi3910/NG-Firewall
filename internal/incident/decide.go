package incident

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// A weak signal that stands alone is shown when it lasts this long.
const lasting = 30 * time.Minute

// Sections of the configuration that decide where traffic may go and how, so that a
// change can cut off anything that is reached through the network.
var steering = []string{"policies", "standards", "ruleSets", "networkTranslations", "nat64", "routes", "routing", "sdwan", "zones", "vrfs"}

// reached are the kinds of things that such a change can cut off.
var reached = []string{onMonitor, onSite, onLine, Internet}

// judge works out what an incident is about, its probable cause, and what to do
// with it. Everything here is a fixed rule, and the reasons say which one it was.
func (m *Manager) judge(i *Incident) {
	slices.SortStableFunc(i.Signals, func(a, b *Signal) int { return a.Time.Compare(b.Time) })
	if n := len(i.Signals) - maxSignals; n > 0 {
		// The first ones tell how it began.
		i.Signals = slices.Delete(i.Signals, maxSignals/2, maxSignals/2+n)
	}
	i.Started, i.Last = i.Signals[0].Time, i.Signals[0].Last
	var subjects []string
	worst := 0
	sources := map[string]bool{}
	for _, x := range i.Signals {
		if x.Last.After(i.Last) {
			i.Last = x.Last
		}
		if !slices.Contains(subjects, x.On) {
			subjects = append(subjects, x.On)
		}
		worst, sources[x.Source] = max(worst, x.Severity), true
	}

	root, dependents := m.root(i)
	i.Suspect = ""
	if dependents == 0 {
		i.Suspect = m.suspect(subjects)
	}
	i.Affected = []string{}
	for _, x := range subjects {
		if x != root.On || i.Suspect != "" {
			i.Affected = append(i.Affected, m.g.Say(x))
		}
	}
	if worst == strong && len(i.Affected) >= 3 {
		worst = severe
	}
	i.Severity = worst
	if root.category != "" {
		i.Category = root.category
	} else if w, ok := meant(root.Kind); ok { // read from the disk
		i.Category = w.category
	}
	i.Title = m.title(root, i.Suspect)
	m.blame(i, subjects)
	i.Cause = m.cause(i, root, dependents)
	m.decide(i, sources)
}

// root is the signal that most others can follow from, and how many do.
func (m *Manager) root(i *Incident) (*Signal, int) {
	best, most := i.Signals[0], -1
	for _, x := range i.Signals {
		n := 0
		for _, y := range i.Signals {
			if _, needs := m.g.above(y.On)[x.On]; needs {
				n++
			}
		}
		if n > most || n == most && x.Severity > best.Severity {
			best, most = x, n
		}
	}
	return best, most
}

// suspect is what all of two or more things need, when none of them needs another.
func (m *Manager) suspect(subjects []string) string {
	if len(subjects) < 2 {
		return ""
	}
	s := m.g.shared(subjects[0], subjects[1])
	for _, x := range subjects[2:] {
		if _, ok := m.g.above(x)[s]; !ok {
			return ""
		}
	}
	return s
}

func (m *Manager) title(root *Signal, suspect string) string {
	if suspect != "" {
		return m.g.Say(suspect) + " probably has trouble"
	}
	t, _, _ := strings.Cut(root.Text, "\n")
	if a, _, ok := strings.Cut(t, ". "); ok {
		t = a
	}
	if root.Source == fromMetric || root.Source == fromLog {
		t = m.g.Say(root.On) + ": " + t
	}
	if r := []rune(t); len(r) > 140 {
		t = string(r[:139]) + "…"
	}
	return strings.TrimRight(t, ".")
}

// blame finds the commit that came right before: the last one that changed something
// that the trouble depends on, or else the last one.
func (m *Manager) blame(i *Incident, subjects []string) {
	on := map[string]bool{}
	for _, x := range subjects {
		on[x] = true
		for y := range m.g.above(x) {
			if y != Machine {
				on[y] = true
			}
		}
	}
	related := func(c *Commit) bool {
		for x := range on {
			if touches(c.Touched, x) {
				return true
			}
		}
		return false
	}
	// What was found before stays, because only the last commits are known.
	i.Related = i.Commit != nil && related(i.Commit)
	for _, c := range m.commits {
		// A commit after the beginning is no cause. It is often the repair.
		if d := i.Started.Sub(c.Time); d < 0 || d > afterCommit {
			continue
		}
		r := related(&c)
		if i.Commit == nil || r && !i.Related || r == i.Related && c.Time.After(i.Commit.Time) {
			i.Commit, i.Related = &c, r
		}
	}
}

func touches(touched []string, x string) bool {
	kind, name, _ := strings.Cut(x, ":")
	if name != "" && slices.Contains(touched, name) {
		return true
	}
	return slices.Contains(reached, kind) && slices.ContainsFunc(touched, func(t string) bool { return slices.Contains(steering, t) })
}

func (m *Manager) cause(i *Incident, root *Signal, dependents int) string {
	commit := ""
	if c := i.Commit; c != nil {
		commit = fmt.Sprintf("Commit %d by %s came %s before", c.Version, c.User, minutes(i.Started.Sub(c.Time)))
	}
	switch {
	case i.Related:
		return commit + " and changed something that this depends on"
	case i.Suspect != "":
		return m.g.Say(i.Suspect) + ". Everything here depends on it, but it reports no fault itself"
	case dependents > 0:
		return m.g.Say(root.On) + ". Everything else here depends on it"
	case commit != "":
		return "Not known. " + commit + ", but changed nothing that this depends on"
	}
	return "Not known"
}

func minutes(d time.Duration) string {
	if n := int(d.Round(time.Minute).Minutes()); n > 1 {
		return fmt.Sprintf("%d minutes", n)
	}
	return "about a minute"
}

// decide says what to do with an incident. Later a trained model can do the same
// with the features, and has to prove first that it is better.
func (m *Manager) decide(i *Incident, sources map[string]bool) {
	muted := !slices.ContainsFunc(i.Signals, func(x *Signal) bool { _, ok := m.s.Muted[x.key()]; return !ok })
	goes := slices.ContainsFunc(i.Signals, func(x *Signal) bool { return x.Active })
	long := m.now().Sub(i.Started)
	if !goes {
		long = i.Last.Sub(i.Started)
	}
	var why []string
	to := api.IncidentDecisionIgnore
	alert := func(reason string) { to, why = api.IncidentDecisionAlert, append(why, reason) }
	switch {
	case i.Verdict == api.IncidentVerdictFalseAlarm:
		why = append(why, "It was marked as a false alarm")
	case muted:
		why = append(why, "The same was marked as a false alarm in the last 30 days")
	default:
		if i.Severity >= severe {
			alert("It is critical")
		}
		if i.Related && i.Severity >= strong {
			alert("It began after a commit that changed something it depends on")
		}
		if len(i.Affected) >= 3 {
			alert(fmt.Sprintf("It affects %d things", len(i.Affected)))
		}
		if to != api.IncidentDecisionIgnore {
			break
		}
		switch {
		case i.Severity >= strong:
			to, why = api.IncidentDecisionShow, append(why, "It is a fault, but not a critical one")
		case len(i.Signals) > 1:
			to, why = api.IncidentDecisionShow, append(why, "Several weak signals belong together")
		case long >= lasting:
			to, why = api.IncidentDecisionShow, append(why, "A weak signal lasts for over 30 minutes")
		default:
			why = append(why, "It is one weak signal that stands alone")
		}
	}
	i.Decision, i.Reasons = to, why
	i.Analyze = to == api.IncidentDecisionAlert || to == api.IncidentDecisionShow && len(sources) > 1
	i.Features = i.features(sources, goes, long)
}

func (i *Incident) features(sources map[string]bool, goes bool, long time.Duration) map[string]float64 {
	yes := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	f := map[string]float64{
		"severity": float64(i.Severity), "signals": float64(len(i.Signals)), "affected": float64(len(i.Affected)),
		"minutes": long.Minutes(), "active": yes(goes), "hour": float64(i.Started.Hour()), "weekday": float64(i.Started.Weekday()),
		"commit": yes(i.Commit != nil), "related": yes(i.Related), "suspect": yes(i.Suspect != ""), "category-" + string(i.Category): 1,
	}
	if i.Commit != nil {
		f["commit-minutes"] = i.Started.Sub(i.Commit.Time).Minutes()
	}
	for s := range sources {
		f["from-"+s] = 1
	}
	for _, x := range i.Signals {
		f["kind-"+x.Kind]++
		f["repeats"] += float64(x.Count - 1)
		if x.Usual > 0 {
			f["times-usual"] = max(f["times-usual"], x.Value/x.Usual)
		}
	}
	return f
}

var severities = map[int]api.IncidentSeverity{weak: api.IncidentSeverityInfo, strong: api.IncidentSeverityWarning, severe: api.IncidentSeverityCritical}

// question asks the assistant for the root cause. It has nothing that others
// wrote, because the assistant does what a question says.
func (i *Incident) question() string {
	var kinds []string
	for _, x := range i.Signals {
		if k := x.Source + " " + x.Kind; !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	q := fmt.Sprintf("The firewall detected an incident. Find its root cause. It began at %s and is about: %s. The signals are: %s.",
		i.Started.Format(time.RFC3339), i.Category, strings.Join(kinds, ", "))
	if c := i.Commit; c != nil {
		q += fmt.Sprintf(" Configuration version %d was committed %s before it began.", c.Version, minutes(i.Started.Sub(c.Time)))
	}
	return q + " Look at the status, the configuration and the logs around that time. Say what the evidence is and how sure you are, and what you could not find out. Propose a fix only if the evidence supports it."
}

// details are the signals as text. Names and messages in it can be from strangers.
func (m *Manager) details(i *Incident) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nSeverity: %s\nProbable cause by fixed rules: %s\n", i.Title, severities[i.Severity], i.Cause)
	if len(i.Affected) > 0 {
		fmt.Fprintf(&b, "Affected: %s\n", strings.Join(i.Affected, ", "))
	}
	for _, x := range i.Signals {
		state := "over"
		if x.Active {
			state = "goes on"
		}
		fmt.Fprintf(&b, "%s %s %s, %s, %d times, %s: %s\n", x.Time.Format(time.RFC3339), x.Source, x.Kind, m.g.Say(x.On), x.Count, state, x.Text)
	}
	return b.String()
}

// Status tells everything for the API.
func (m *Manager) Status() api.IncidentStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := api.IncidentStatus{Enabled: m.on, Incidents: []api.Incident{}, Measurements: len(m.d.lines), Patterns: len(m.s.Logs.Patterns)}
	for _, l := range m.d.lines {
		if l.day.known {
			out.Learned++
		}
	}
	if m.on && !m.s.Logs.Since.IsZero() {
		t := m.s.Logs.Since.Add(learnLogs)
		out.LogsLearnedAt = &t
	}
	some := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	word := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	for _, i := range m.s.Incidents {
		x := api.Incident{Id: i.ID, Title: i.Title, State: api.IncidentStateOpen, Severity: severities[i.Severity], Category: i.Category, Decision: i.Decision, Reasons: slices.Clone(i.Reasons),
			Started: i.Started, Last: i.Last, Ended: some(i.Ended), Cause: i.Cause, Affected: slices.Clone(i.Affected), Signals: []api.IncidentSignal{}, Conversation: word(i.Conversation)}
		if !i.open() {
			x.State = api.IncidentStateResolved
		}
		if i.Verdict != "" {
			v := i.Verdict
			x.Verdict = &v
		}
		if c := i.Commit; c != nil {
			x.Commit = &api.IncidentCommit{Version: c.Version, Previous: c.Previous, User: c.User, Comment: word(c.Comment), Time: c.Time, Related: i.Related}
		}
		for _, s := range i.Signals {
			y := api.IncidentSignal{Time: s.Time, Last: s.Last, Source: api.IncidentSignalSource(s.Source), Kind: s.Kind, Subject: m.g.Say(s.On), Text: s.Text,
				Severity: api.IncidentSignalSeverity(severities[s.Severity]), Active: s.Active, Count: s.Count}
			if s.Usual != 0 || s.Value != 0 {
				v, u := s.Value, s.Usual
				y.Value, y.Usual = &v, &u
			}
			x.Signals = append(x.Signals, y)
		}
		out.Incidents = append(out.Incidents, x)
	}
	slices.SortStableFunc(out.Incidents, func(a, b api.Incident) int {
		if a.State != b.State {
			return cmp.Compare(a.State, b.State) // open comes before resolved
		}
		return b.Started.Compare(a.Started)
	})
	return out
}
