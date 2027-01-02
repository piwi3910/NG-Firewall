package review

import (
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Facts are what the configuration does not tell. Everything can be missing.
type Facts struct {
	Now time.Time
	// Usage tells how much each policy was used.
	Usage map[string]Use
	// Ports are what policies for every service were used for, such as tcp 443,
	// where that is on record for long enough.
	Ports      map[string][]string
	PortsSince time.Time
	// Empty lists objects that should hold something and do not.
	Empty map[string]bool
	// Behind lists zones whose addresses are all private now, so that the
	// internet gets there only if another router passes it on.
	Behind map[string]bool
	// SecurityUpdate is a newer version that fixes security problems.
	SecurityUpdate string
}

// Finding is something to look at.
type Finding struct {
	api.SecurityFinding
	// Fix changes the configuration as the finding proposes, or is nil.
	Fix func(c *model.Config)
}

// Report is what a review found.
type Report struct {
	Score    int
	Checks   []api.SecurityCheckResult
	Findings []Finding
}

const (
	high   = api.ImportanceHigh
	medium = api.ImportanceMedium
	low    = api.ImportanceLow
)

var (
	weight = map[api.Importance]int{high: 10, medium: 4, low: 1}
	rank   = map[api.Importance]int{high: 0, medium: 1, low: 2}
)

// atRisk is the highest score while something important is open.
const atRisk = 59

type check struct {
	name       string
	area       api.SecurityCheckResultArea
	importance api.Importance // the most that it finds
	title      string         // what is right when it passes
	// run adds what it finds, and reports whether the check applies.
	run func(r *reviewer) bool
}

type reviewer struct {
	c        model.Config // as people entered it
	facts    Facts
	internet []string
	behind   map[string]bool // zones of internet that are behind another router
	policies []api.Policy    // those that are on, with rule sets in their place
	check    check
	kind     api.SecurityFindingKind
	findings []Finding
	accepted map[string]*string
}

func newReviewer(c model.Config, f Facts) *reviewer {
	if f.Now.IsZero() {
		f.Now = time.Now()
	}
	r := &reviewer{c: c, facts: f, internet: model.InternetZones(c), accepted: map[string]*string{}}
	inUse := slices.DeleteFunc(slices.Clone(c.Zones), func(z api.Zone) bool {
		return !slices.ContainsFunc(z.Interfaces, func(i string) bool { return model.Usable(c, i) })
	})
	r.behind = map[string]bool{}
	r.internet = slices.DeleteFunc(r.internet, func(z string) bool {
		r.behind[z] = f.Behind[z]
		// With one zone, the firewall is a device in the network of that router.
		return f.Behind[z] && len(inUse) == 1
	})
	for _, p := range model.WithSets(c).Policies {
		if !model.Bool(p.Disabled) {
			r.policies = append(r.policies, p)
		}
	}
	if c.SecurityCheck != nil {
		for _, a := range model.List(c.SecurityCheck.Accepted) {
			r.accepted[a.Finding] = a.Reason
		}
	}
	return r
}

type found struct {
	of         string // what it is about, if the check can find several things
	importance api.Importance
	title      string
	text       string
	path       []string
	fix        string
	do         func(c *model.Config)
}

func (r *reviewer) add(f found) {
	x := api.SecurityFinding{Id: r.check.name, Check: r.check.name, Kind: r.kind, Importance: f.importance, Title: f.title, Text: f.text}
	if f.of != "" {
		x.Id += "/" + f.of
	}
	if len(f.path) > 0 {
		x.Path = &f.path
	}
	if f.do != nil {
		x.Fix = &f.fix
	}
	if why, ok := r.accepted[x.Id]; ok {
		x.Accepted, x.Reason = model.Ptr(true), why
	}
	r.findings = append(r.findings, Finding{x, f.do})
}

// Look reviews c.
func Look(c model.Config, facts Facts) Report {
	r := newReviewer(c, facts)
	out := Report{Checks: []api.SecurityCheckResult{}}
	all, lost, risk := 0, 0, false
	r.kind = api.SecurityFindingKindSecurity
	for _, x := range checks {
		r.check = x
		at := len(r.findings)
		if !x.run(r) {
			r.findings = r.findings[:at]
			continue
		}
		res := api.SecurityCheckResult{Name: x.name, Area: x.area, Title: x.title, Importance: x.importance, State: api.SecurityCheckResultStatePassed}
		worst := 0
		for _, f := range r.findings[at:] {
			if model.Bool(f.Accepted) {
				if res.State == api.SecurityCheckResultStatePassed {
					res.State = api.SecurityCheckResultStateAccepted
				}
				continue
			}
			res.State = api.SecurityCheckResultStateFailed
			worst = max(worst, weight[f.Importance])
			risk = risk || f.Importance == high
		}
		all += weight[x.importance]
		lost += worst
		out.Checks = append(out.Checks, res)
	}
	if all > 0 {
		// Rounded down, so only a firewall without findings has 100.
		out.Score = 100 * (all - lost) / all
	}
	if risk {
		out.Score = min(out.Score, atRisk)
	}
	r.kind = api.SecurityFindingKindPolicy
	r.advise()
	out.Findings = r.findings
	slices.SortStableFunc(out.Findings, func(a, b Finding) int {
		if x, y := model.Bool(a.Accepted), model.Bool(b.Accepted); x != y {
			if x {
				return 1
			}
			return -1
		}
		return rank[a.Importance] - rank[b.Importance]
	})
	return out
}

// policy finds a policy that people entered, to change it.
func policy(c *model.Config, name string) *api.Policy {
	if i := at(c, name); i >= 0 {
		return &c.Policies[i]
	}
	return nil
}

func at(c *model.Config, name string) int {
	return slices.IndexFunc(c.Policies, func(p api.Policy) bool { return p.Name == name })
}

// where is the path of a policy, which can be in a rule set.
func (r *reviewer) where(name string, more ...string) []string {
	if applying, rule, ok := strings.Cut(name, "."); ok {
		for _, p := range r.c.Policies {
			if p.Name == applying {
				return append([]string{"ruleSets", model.Str(p.RuleSet), "policies", rule}, more...)
			}
		}
	}
	return append([]string{"policies", name}, more...)
}

func words(l []string) string {
	if n := len(l); n > 1 {
		return strings.Join(l[:n-1], ", ") + " and " + l[n-1]
	}
	return strings.Join(l, "")
}

// some names the first few of a list.
func some(l []string) string {
	const few = 5
	if len(l) <= few {
		return words(l)
	}
	return strings.Join(l[:few], ", ") + " and others"
}
