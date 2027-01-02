package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// BehaviourChecks are all things that unusual behaviour looks for.
var BehaviourChecks = []api.BehaviourChecks{api.BehaviourChecksCountry, api.BehaviourChecksVolume, api.BehaviourChecksScan}

// Behaviour returns the settings for unusual behaviour, or false when it is off.
// It learns from what reporting counts, so it rests while that is off.
func Behaviour(c Config) (api.Behaviour, bool) {
	if c.Behaviour == nil || !Bool(c.Behaviour.Enabled) || !Reports(c) {
		return api.Behaviour{}, false
	}
	return *c.Behaviour, true
}

// Checks reports whether c looks for one kind of unusual behaviour.
func Checks(c Config, check api.BehaviourChecks) bool {
	b, on := Behaviour(c)
	return on && (len(List(b.Checks)) == 0 || slices.Contains(List(b.Checks), check))
}

// LearnDays is on how many days a device must have been in use to be known.
func LearnDays(b api.Behaviour) int {
	if b.LearnDays != nil {
		return *b.LearnDays
	}
	return 7
}

func (v *checker) behaviour() {
	if v.c.Behaviour == nil {
		return
	}
	b := *v.c.Behaviour
	p := func(f string) []string { return at("behaviour", f) }
	refs(v, byName(v.c.Addresses, func(a api.Address) string { return a.Name }), "address object", List(b.Exceptions), p("exceptions"))
	for _, c := range List(b.Checks) {
		if !slices.Contains(BehaviourChecks, c) {
			v.add(p("checks"), "Choose country, volume or scan")
		}
	}
	if n := LearnDays(b); n < 1 || n > 30 {
		v.add(p("learnDays"), "Use 1 to 30 days")
	}
}
