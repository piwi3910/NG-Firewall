package model

import (
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// BlockAttackers returns the settings of automatic blocks, or false when they
// are off.
func BlockAttackers(c Config) (api.BlockAttackers, bool) {
	if c.BlockAttackers == nil || !Bool(c.BlockAttackers.Enabled) {
		return api.BlockAttackers{}, false
	}
	return *c.BlockAttackers, true
}

// BlockInterfaces lists the interfaces where attackers come in.
func BlockInterfaces(c Config) []string {
	b, _ := BlockAttackers(c)
	var out []string
	for _, z := range c.Zones {
		if slices.Contains(List(b.Zones), z.Name) {
			out = append(out, z.Interfaces...)
		}
	}
	return out
}

// Blocks reports whether reason blocks a sender. Without a choice, only failed
// sign-ins do.
func Blocks(b api.BlockAttackers, reason api.BlockAttackersReasons) bool {
	if l := List(b.Reasons); len(l) > 0 {
		return slices.Contains(l, reason)
	}
	return reason == api.BlockAttackersReasonsSignIn
}

// BlockTime is how long a sender stays blocked.
func BlockTime(b api.BlockAttackers) time.Duration {
	if b.Minutes != nil {
		return time.Duration(*b.Minutes) * time.Minute
	}
	return time.Hour
}

func (v *checker) blockAttackers() {
	if v.c.BlockAttackers == nil {
		return
	}
	b := *v.c.BlockAttackers
	p := func(f string) []string { return at("blockAttackers", f) }
	refs(v, byName(v.c.Zones, func(z api.Zone) string { return z.Name }), "zone", List(b.Zones), p("zones"))
	refs(v, byName(v.c.Addresses, func(a api.Address) string { return a.Name }), "address object", List(b.Exceptions), p("exceptions"))
	for _, r := range List(b.Reasons) {
		if !r.Valid() {
			v.add(p("reasons"), "Choose sign-in or attack")
		}
	}
	if b.Minutes != nil && (*b.Minutes < 1 || *b.Minutes > 525600) {
		v.add(p("minutes"), "Use 1 to 525600 minutes")
	}
	if Bool(b.Enabled) && len(List(b.Zones)) == 0 {
		v.add(p("zones"), "Choose the zones where the internet comes in")
	}
}
