package model

import (
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Quarantine returns the settings of quarantine, or false when it is off.
func Quarantine(c Config) (api.Quarantine, bool) {
	if c.Quarantine == nil || !Bool(c.Quarantine.Enabled) {
		return api.Quarantine{}, false
	}
	return *c.Quarantine, true
}

// QuarantineInterfaces lists the interfaces whose devices can go into quarantine.
func QuarantineInterfaces(c Config) []string {
	q, _ := Quarantine(c)
	var out []string
	for _, z := range c.Zones {
		if slices.Contains(List(q.Zones), z.Name) {
			out = append(out, z.Interfaces...)
		}
	}
	return out
}

// QuarantineTime is how long a device stays there.
func QuarantineTime(q api.Quarantine) time.Duration {
	if q.Minutes != nil {
		return time.Duration(*q.Minutes) * time.Minute
	}
	return time.Hour
}

func (v *checker) quarantine() {
	if v.c.Quarantine == nil {
		return
	}
	q := *v.c.Quarantine
	p := func(f string) []string { return at("quarantine", f) }
	known := byName(v.c.Addresses, func(a api.Address) string { return a.Name })
	refs(v, byName(v.c.Zones, func(z api.Zone) string { return z.Name }), "zone", List(q.Zones), p("zones"))
	refs(v, known, "address object", List(q.Exceptions), p("exceptions"))
	refs(v, known, "address object", List(q.Allow), p("allow"))
	for _, r := range List(q.Reasons) {
		if !r.Valid() {
			v.add(p("reasons"), "Choose attack, threat, decoy, dns, country, volume, scan or flood")
		}
	}
	if q.Severity != nil && *q.Severity != "" && !q.Severity.Valid() {
		v.add(p("severity"), "Choose critical, major or minor")
	}
	if q.Minutes != nil && (*q.Minutes < 1 || *q.Minutes > 525600) {
		v.add(p("minutes"), "Use 1 to 525600 minutes")
	}
	if !Bool(q.Enabled) {
		return
	}
	if len(List(q.Zones)) == 0 {
		v.add(p("zones"), "Choose the zones whose devices can go into quarantine")
	}
	if _, on := Threats(v.c); slices.Contains(List(q.Reasons), api.QuarantineReasonsThreat) && !on {
		v.add(p("reasons"), "Turn threat blocking on, or leave out threat")
	}
	if slices.Contains(List(q.Reasons), api.QuarantineReasonsDecoy) && len(Decoys(v.c)) == 0 {
		v.add(p("reasons"), "Turn the decoy on, or leave out decoy")
	}
	if f := v.c.DnsFilter; slices.Contains(List(q.Reasons), api.QuarantineReasonsDns) && (f == nil || !Bool(f.Enabled)) {
		v.add(p("reasons"), "Turn the DNS filter on, or leave out dns")
	}
	for _, r := range List(q.Reasons) {
		if slices.Contains(BehaviourChecks, api.BehaviourChecks(r)) && !Checks(v.c, api.BehaviourChecks(r)) {
			v.add(p("reasons"), "Turn reporting and unusual behaviour on, with the check %s, or leave out %s", r, r)
		}
	}
}
