package model

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Window is a time in which a time range holds.
type Window struct{ From, To time.Time }

var clockRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

var weekdays = []api.TimePeriodDays{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}

var weeks = []api.TimePeriodWeeks{"first", "second", "third", "fourth"}

// far is how many days to look ahead for the next time: until the day after any 29th of February
// but for the one that a century leaves out.
const far = 4*366 + 1

// starts says whether p begins on a day.
func starts(p api.TimePeriod, day time.Time) bool {
	if l := List(p.Dates); len(l) > 0 {
		return slices.Contains(l, day.Format(time.DateOnly))
	}
	last := day.AddDate(0, 0, 1).Day() == 1
	if l := List(p.MonthDays); len(l) > 0 && !slices.Contains(l, strconv.Itoa(day.Day())) && !(last && slices.Contains(l, "last")) {
		return false
	}
	if l := List(p.Months); len(l) > 0 && !slices.Contains(l, api.TimePeriodMonths(strings.ToLower(day.Month().String()))) {
		return false
	}
	if l := List(p.Days); len(l) > 0 && !slices.Contains(l, weekdays[day.Weekday()]) {
		return false
	}
	if l := List(p.Weeks); len(l) > 0 {
		n := (day.Day() - 1) / 7
		lastWeek := day.AddDate(0, 0, 7).Month() != day.Month()
		return n < len(weeks) && slices.Contains(l, weeks[n]) || lastWeek && slices.Contains(l, "last")
	}
	return true
}

// Windows lists when any of these time ranges of c holds, for some days from the one before
// now. Each day is worked out by itself, so a change to summer time moves the
// windows with the clock on the wall.
func Windows(c Config, names []string, now time.Time, days int) []Window {
	return slices.DeleteFunc(windows(c, names, now, 1, days), func(w Window) bool { return !w.To.After(now) })
}

// windows also has those that are over, from back days ago.
func windows(c Config, names []string, now time.Time, back, days int) []Window {
	at := func(day time.Time, clock string) time.Time {
		h, _ := strconv.Atoi(clock[:2])
		m, _ := strconv.Atoi(clock[3:])
		return time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, day.Location())
	}
	now = now.In(Location(c))
	first := time.Date(now.Year(), now.Month(), now.Day()-back, 0, 0, 0, 0, now.Location())
	var out []Window
	for _, r := range List(c.TimeRanges) {
		if !slices.Contains(names, r.Name) {
			continue
		}
		for _, p := range r.Periods {
			start, end := Str(p.Start), Str(p.End)
			if start != "" && !clockRE.MatchString(start) || end != "" && !clockRE.MatchString(end) {
				continue
			}
			if start == "" {
				start = "00:00"
			}
			for d := range back + days {
				day := first.AddDate(0, 0, d)
				if !starts(p, day) {
					continue
				}
				w := Window{From: at(day, start)}
				switch {
				case end == "":
					w.To = day.AddDate(0, 0, 1)
				case end <= start:
					w.To = at(day.AddDate(0, 0, 1), end)
				default:
					w.To = at(day, end)
				}
				if w.From.Before(w.To) {
					out = append(out, w)
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b Window) int { return a.From.Compare(b.From) })
	merged := out[:0]
	for _, w := range out {
		if n := len(merged); n > 0 && !w.From.After(merged[n-1].To) {
			if w.To.After(merged[n-1].To) {
				merged[n-1].To = w.To
			}
			continue
		}
		merged = append(merged, w)
	}
	return merged
}

// Around returns the last window of these time ranges that began, if that was in the last weeks, and
// the next one. Either can be zero.
func Around(c Config, names []string, now time.Time) (last, next Window) {
	for _, w := range windows(c, names, now, 40, far) {
		if w.From.After(now) {
			return last, w
		}
		last = w
	}
	return last, next
}

// Within reports whether now is in the window.
func (w Window) Within(now time.Time) bool { return !now.Before(w.From) && now.Before(w.To) }

// Ahead lists the next windows of these time ranges, at most n.
func Ahead(c Config, names []string, now time.Time, n int) []Window {
	for days := 62; ; days *= 5 {
		l := Windows(c, names, now, min(days, far))
		if len(l) > n || days >= far { // the last one could go on
			return l[:min(len(l), n)]
		}
	}
}

// Holds reports whether one of the time ranges holds at now. No ranges mean
// always.
func Holds(c Config, during *[]string, now time.Time) bool {
	return len(List(during)) == 0 || slices.ContainsFunc(Windows(c, *during, now, 1), func(w Window) bool { return w.Within(now) })
}

// UsedTimes lists the choices of time ranges that policies make.
func UsedTimes(c Config) [][]string {
	var out [][]string
	add := func(l *[]string) {
		if len(List(l)) > 0 {
			out = append(out, *l)
		}
	}
	for _, p := range c.Policies {
		add(p.During)
	}
	for _, r := range List(c.PolicyRoutes) {
		add(r.During)
	}
	for _, r := range c.SourceNat {
		add(r.During)
	}
	for _, r := range c.DestinationNat {
		add(r.During)
	}
	slices.SortFunc(out, slices.Compare[[]string])
	return slices.CompactFunc(out, slices.Equal[[]string])
}

func (v *checker) times() {
	ranges := keys(v, "timeRanges", List(v.c.TimeRanges), func(r api.TimeRange) string { return r.Name }, nameRE, nameRule)
	for _, r := range List(v.c.TimeRanges) {
		if len(r.Periods) == 0 {
			v.add(at("timeRanges", r.Name, "periods"), "Add a period")
		}
		seen := map[string]bool{}
		for _, p := range r.Periods {
			where := func(f string) []string { return at("timeRanges", r.Name, "periods", p.Name, f) }
			if seen[p.Name] || !nameRE.MatchString(p.Name) {
				v.add(where("name"), "Give each period its own name. %s", nameRule)
			}
			seen[p.Name] = true
			for f, s := range map[string]string{"start": Str(p.Start), "end": Str(p.End)} {
				if s != "" && !clockRE.MatchString(s) {
					v.add(where(f), "%q is not a time, such as 08:00", s)
				}
			}
			for _, d := range List(p.Days) {
				if !slices.Contains(weekdays, d) {
					v.add(where("days"), "%q is not a day", d)
				}
			}
			v.calendar(p, where)
		}
	}
	during := func(l *[]string, path ...string) { refs(v, ranges, "time range", List(l), at(path...)) }
	// Something that only runs when a range begins never does in one without an end.
	begins := func(l *[]string, path ...string) {
		during(l, path...)
		for _, n := range List(l) {
			if slices.ContainsFunc(ranges[n].Periods, always) {
				v.add(at(path...), "The time range %s always holds, so it never begins. Choose one that ends", n)
			}
		}
	}
	for _, p := range v.c.Policies {
		during(p.During, "policies", p.Name, "during")
	}
	for _, s := range List(v.c.Schedules) {
		if Str(s.Time) == "" && s.EveryMinutes == nil {
			begins(s.During, "schedules", s.Name, "during")
		} else {
			during(s.During, "schedules", s.Name, "during")
		}
	}
	for _, l := range List(v.c.InternetLines) {
		during(l.During, "internetLines", l.Interface, "during")
	}
	for _, a := range List(v.c.Alerts) {
		during(a.During, "alerts", a.Name, "during")
	}
	for _, r := range List(v.c.NotificationRules) {
		during(r.During, "notificationRules", r.Name, "during")
	}
	for _, r := range WatchdogRules(v.c) {
		during(r.During, "watchdog", "rules", r.Name, "during")
	}
	for _, s := range SSHServers(v.c) {
		during(s.During, "sshServers", s.Name, "during")
	}
	for _, s := range WorkloadSchedules(v.c) {
		if Str(s.Time) == "" {
			begins(s.During, "workloadBackup", "schedules", s.Name, "during")
		} else {
			during(s.During, "workloadBackup", "schedules", s.Name, "during")
		}
	}
	if u := v.c.Updates; u != nil {
		during(u.CheckDuring, "updates", "checkDuring")
		during(u.InstallDuring, "updates", "installDuring")
	}
	if r := v.c.Reporting; r != nil {
		begins(r.During, "reporting", "during")
	}
}

// always reports whether a period has no end.
func always(p api.TimePeriod) bool {
	start, end := Str(p.Start), Str(p.End)
	if start == "" {
		start = "00:00"
	}
	return len(List(p.Days))+len(List(p.Weeks))+len(List(p.MonthDays))+len(List(p.Months))+len(List(p.Dates)) == 0 && (end == start || end == "" && start == "00:00")
}

// calendar checks on which days of a month or year a period begins.
func (v *checker) calendar(p api.TimePeriod, where func(string) []string) {
	for _, w := range List(p.Weeks) {
		if !w.Valid() {
			v.add(where("weeks"), "%q is not possible. Use first, second, third, fourth or last", w)
		}
	}
	longest := 0 // of the chosen months
	for _, m := range List(p.Months) {
		if !m.Valid() {
			v.add(where("months"), "%q is not a month", m)
			continue
		}
		for i := time.January; i <= time.December; i++ {
			if strings.EqualFold(i.String(), string(m)) {
				longest = max(longest, time.Date(2028, i+1, 0, 0, 0, 0, 0, time.UTC).Day()) // a leap year
			}
		}
	}
	if longest == 0 {
		longest = 31
	}
	some := false
	for _, d := range List(p.MonthDays) {
		n, err := strconv.Atoi(d)
		if d != "last" && (err != nil || n < 1 || n > 31 || strconv.Itoa(n) != d) {
			v.add(where("monthDays"), "%q is not a day of a month. Use a number from 1 to 31, or last", d)
			n = 1
		}
		some = some || n <= longest
	}
	if len(List(p.MonthDays)) > 0 && !some {
		v.add(where("monthDays"), "None of the chosen months has such a day")
	}
	for _, d := range List(p.Dates) {
		if _, err := time.Parse(time.DateOnly, d); err != nil {
			v.add(where("dates"), "%q is not a date, such as 2027-03-19", d)
		}
	}
	for f, empty := range map[string]bool{"dates": p.Dates != nil && len(*p.Dates) == 0, "monthDays": p.MonthDays != nil && len(*p.MonthDays) == 0, "weeks": p.Weeks != nil && len(*p.Weeks) == 0} {
		if empty { // it would hold every day
			v.add(where(f), "Choose at least one")
		}
	}
	switch {
	case len(List(p.Dates)) > 0 && len(List(p.Days))+len(List(p.Weeks))+len(List(p.MonthDays))+len(List(p.Months)) > 0:
		v.add(where("dates"), "Dates stand alone. Make another period for days that come again")
	case len(List(p.Weeks)) > 0 && len(List(p.MonthDays)) > 0:
		v.add(where("weeks"), "Choose days of the month or weeks, not both. Make another period for the other")
	case len(List(p.Weeks)) > 0 && len(List(p.Days)) == 0:
		v.add(where("days"), "Choose the day of the week too, such as friday")
	}
}

// UserPolicies lists the policies whose traffic depends on who sends it, also
// those that leave the decision to others. Who is left out from tenant
// restrictions is among them, each as a policy of its own.
func UserPolicies(c Config) []api.Policy {
	var out []api.Policy
	add := func(name string, users *[]string) {
		if name = PolicyOf(name); len(List(users)) > 0 && !slices.ContainsFunc(out, func(p api.Policy) bool { return p.Name == name }) {
			out = append(out, api.Policy{Name: name, Users: users})
		}
	}
	for _, p := range c.Policies {
		add(p.Name, p.Users)
	}
	for _, r := range List(c.PolicyRoutes) {
		add(r.Name, r.Users)
	}
	for _, r := range c.SourceNat {
		add(r.Name, r.Users)
	}
	for _, r := range c.DestinationNat {
		add(r.Name, r.Users)
	}
	for _, b := range Bypasses(c) {
		add(b.Name, b.Users)
	}
	return out
}

// KeywordOf finds the keyword for log entries of a policy, or of what is
// blocked between two zones when policy is empty.
func KeywordOf(c Config, policy, from, to string) string {
	if policy == "" {
		if s := standardFor(c, api.Policy{From: from, To: to}, func(s api.Standard) bool { return s.LogKeyword != nil }); s != nil {
			return Str(s.LogKeyword)
		}
		return ""
	}
	for _, p := range c.Policies {
		if p.Name == policy {
			return Str(p.LogKeyword)
		}
	}
	for _, s := range List(c.PublishedServices) {
		if s.Name == policy {
			return Str(s.LogKeyword)
		}
	}
	return ""
}

// Quiet reports whether traffic that no policy allows stays out of the log.
func Quiet(c Config, from, to string) bool {
	s := standardFor(c, api.Policy{From: from, To: to}, func(s api.Standard) bool { return s.Quiet != nil })
	return s != nil && Bool(s.Quiet)
}
