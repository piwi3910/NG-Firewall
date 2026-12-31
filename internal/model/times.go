package model

import (
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// Window is a time in which a time range holds.
type Window struct{ From, To time.Time }

var clockRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

var weekdays = []api.TimePeriodDays{"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"}

// Windows lists when any of these time ranges of c holds, for some days from the one before
// now. Each day is worked out by itself, so a change to summer time moves the
// windows with the clock on the wall.
func Windows(c Config, names []string, now time.Time, days int) []Window {
	at := func(day time.Time, clock string) time.Time {
		h, _ := strconv.Atoi(clock[:2])
		m, _ := strconv.Atoi(clock[3:])
		return time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, day.Location())
	}
	now = now.In(Location(c))
	first := time.Date(now.Year(), now.Month(), now.Day()-1, 0, 0, 0, 0, now.Location())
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
			for d := range days + 1 {
				day := first.AddDate(0, 0, d)
				if l := List(p.Days); len(l) > 0 && !slices.Contains(l, weekdays[day.Weekday()]) {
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
				if w.From.Before(w.To) && w.To.After(now) {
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

// Holds reports whether one of the time ranges holds at now. No ranges mean
// always.
func Holds(c Config, during *[]string, now time.Time) bool {
	return len(List(during)) == 0 || slices.ContainsFunc(Windows(c, *during, now, 1), func(w Window) bool { return !now.Before(w.From) && now.Before(w.To) })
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
		}
	}
	for _, p := range v.c.Policies {
		refs(v, ranges, "time range", List(p.During), at("policies", p.Name, "during"))
	}
}

// UserPolicies lists the policies whose traffic depends on who sends it, also
// those that leave the decision to others.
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
