package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Threats returns the settings of threat blocking, or false when it is off.
func Threats(c Config) (api.ThreatBlocking, bool) {
	if c.ThreatBlocking == nil || !Bool(c.ThreatBlocking.Enabled) {
		return api.ThreatBlocking{}, false
	}
	return *c.ThreatBlocking, true
}

// ThreatInterfaces lists the interfaces where the internet comes in.
func ThreatInterfaces(c Config) []string {
	t, _ := Threats(c)
	var out []string
	for _, z := range c.Zones {
		if slices.Contains(List(t.Zones), z.Name) {
			out = append(out, z.Interfaces...)
		}
	}
	return out
}

func (v *checker) threats() {
	if v.c.ThreatBlocking == nil {
		return
	}
	t := *v.c.ThreatBlocking
	p := func(f string) []string { return at("threatBlocking", f) }
	known := map[string]api.Address{}
	for _, a := range v.c.Addresses {
		known[a.Name] = a
	}
	zones := map[string]api.Zone{}
	for _, z := range v.c.Zones {
		zones[z.Name] = z
	}
	refs(v, zones, "zone", List(t.Zones), p("zones"))
	refs(v, known, "address object", List(t.Lists), p("lists"))
	refs(v, known, "address object", List(t.Exceptions), p("exceptions"))
	for _, n := range List(t.Lists) {
		if slices.Contains(List(t.Exceptions), n) {
			v.add(p("exceptions"), "%q is both blocked and an exception", n)
		}
	}
	v.threatRules(t, known, zones)
	if t.EarlyDrop != nil && *t.EarlyDrop != "" && !t.EarlyDrop.Valid() {
		v.add(p("earlyDrop"), "Choose auto or off")
	}
	if Bool(t.Enabled) {
		if len(List(t.Zones)) == 0 {
			v.add(p("zones"), "Choose the zones where the internet comes in")
		}
		if len(List(t.Lists)) == 0 && len(List(t.Overrides)) == 0 {
			v.add(p("lists"), "Choose what to block")
		}
	}
}
