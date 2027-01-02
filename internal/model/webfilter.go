package model

import (
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// maxWebFilters keeps the numbers of all filters below what fits in a packet
// mark.
const maxWebFilters = 1000

func (v *checker) webFilters() {
	list := List(v.c.WebFilters)
	known := keys(v, "webFilters", list, func(f api.WebFilter) string { return f.Name }, nameRE, nameRule)
	if len(list) > maxWebFilters {
		v.add(at("webFilters"), "Use at most %d web filters", maxWebFilters)
	}
	for _, f := range list {
		where := func(s string) []string { return at("webFilters", f.Name, s) }
		for i, c := range List(f.Categories) {
			if !c.Valid() {
				v.add(where("categories"), "There is no category named %q", c)
			} else if slices.Contains(List(f.Categories)[:i], c) {
				v.add(where("categories"), "%q is listed twice", c)
			}
		}
		if f.Unnamed != nil && *f.Unnamed != "" && !f.Unnamed.Valid() {
			v.add(where("unnamed"), "Choose allow or block")
		}
		for field, sites := range map[string][]string{"block": List(f.Block), "allow": List(f.Allow)} {
			for _, s := range sites {
				switch _, err := ipset.Parse(s); {
				case strings.ContainsAny(s, "/?") && err != nil:
					v.add(where(field), "%q has more than the name of a website. Only the name shows from outside, so enter one such as example.com", s)
				case err != nil && (len(s) > 253 || !domainRE.MatchString(s)):
					v.add(where(field), "%q is not the name of a website. Enter one such as example.com, which includes every name below it", s)
				}
			}
		}
		if Bool(f.OnlyAllowed) && len(List(f.Allow)) == 0 {
			v.add(where("allow"), "Add the websites that may be visited, or turn off that all others are blocked")
		}
	}
	for _, p := range v.c.Policies {
		if n := Str(p.WebFilter); n != "" {
			ref(v, known, "web filter", n, at("policies", p.Name, "webFilter"))
		}
	}
}
