package model

import (
	"slices"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// Guarded is a policy that has limits for each sender.
type Guarded struct {
	Name  string
	Guard api.PolicyGuard
	From  []string // zones. Empty means any
}

// Blocks reports whether a sender that goes over a limit is blocked for a while.
func (g Guarded) Blocks() bool {
	return g.Guard.Then != nil && *g.Guard.Then == api.PolicyGuardThenBlock
}

// Time is how long it stays blocked.
func (g Guarded) Time() time.Duration {
	if g.Guard.Minutes != nil {
		return time.Duration(*g.Guard.Minutes) * time.Minute
	}
	return 10 * time.Minute
}

// Guards lists the policies with limits, also those that send to a pool. It
// wants the effective configuration.
func Guards(c Config) []Guarded {
	var out []Guarded
	add := func(name string, g *api.PolicyGuard, from []string) {
		if g == nil {
			return
		}
		if i := slices.IndexFunc(out, func(o Guarded) bool { return o.Name == name }); i >= 0 {
			out[i].From = append(out[i].From, from...)
			return
		}
		out = append(out, Guarded{name, *g, from})
	}
	for _, p := range active(c.Policies) {
		var from []string
		if p.From != "" {
			from = []string{p.From}
		}
		add(p.Name, p.Guard, from)
	}
	for _, s := range Published(c) {
		add(PolicyOf(s.Name), s.Guard, slices.Clone(s.From))
	}
	return out
}

func (v *checker) guard(p api.Policy, where func(...string) []string) {
	if p.Guard == nil {
		return
	}
	g := *p.Guard
	if p.Action != api.PolicyActionAllow && p.Action != api.PolicyActionContinue {
		v.add(where("guard"), "Limits need the action allow or continue. A refused connection has none")
	}
	if len(List(p.Apps)) > 0 {
		v.add(where("guard"), "The app shows only after a connection has begun, too late to count it. Choose by service instead")
	}
	if g.NewPerMinute == nil && g.Open == nil && g.Scans == nil {
		v.add(where("guard", "newPerMinute"), "Enter at least one limit: new connections, open connections or scans")
	}
	for f, n := range map[string]*int{"newPerMinute": g.NewPerMinute, "open": g.Open, "scans": g.Scans} {
		if n != nil && (*n < 1 || *n > 1000000) {
			v.add(where("guard", f), "Use 1 to 1000000")
		}
	}
	if g.Then != nil && *g.Then != "" && !g.Then.Valid() {
		v.add(where("guard", "then"), "Choose limit or block")
	}
	if g.Minutes != nil {
		if *g.Minutes < 1 || *g.Minutes > 525600 {
			v.add(where("guard", "minutes"), "Use 1 to 525600 minutes")
		}
		if g.Then == nil || *g.Then != api.PolicyGuardThenBlock {
			v.add(where("guard", "minutes"), "Only the choice block uses this")
		}
	}
}

// InternetZones lists the zones that lead to the internet: those with source
// NAT, or else those of a connection to a provider.
func InternetZones(c Config) []string {
	var out []string
	for _, n := range Effective(c).SourceNat {
		if !Bool(n.Disabled) && !Bool(n.Keep) && !slices.Contains(out, n.To) {
			out = append(out, n.To)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, z := range c.Zones {
		if slices.ContainsFunc(z.Interfaces, func(n string) bool {
			return slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return i.Name == n && FromProvider(i) })
		}) {
			out = append(out, z.Name)
		}
	}
	return out
}
