package model

import (
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

// Overrides of threat blocking become address objects of their own in Effective, so
// the rules treat them as any other object. A user cannot make a name with a dot.
// What they hold follows the time, see OverrideRanges.
const (
	threatObject = "threat."
	// ThreatAllowed holds what no list blocks, ThreatBlocked what is always blocked.
	ThreatAllowed = threatObject + "allow"
	ThreatBlocked = threatObject + "block"
	// ThreatOverrides is what counters and the log call the blocked ones.
	ThreatOverrides = "overrides"
)

// ThreatAllowedFrom is the object with what only this list does not block.
func ThreatAllowedFrom(list string) string { return ThreatAllowed + "." + list }

// Hidden reports whether an object only exists for the rules.
func Hidden(object string) bool { return strings.HasPrefix(object, threatObject) }

// OverrideActive reports whether an override counts at a time.
func OverrideActive(o api.ThreatOverride, now time.Time) bool {
	return !Bool(o.Disabled) && (o.Until == nil || o.Until.After(now))
}

// OverrideDomain returns the domain that an override is about, if it is about one.
func OverrideDomain(o api.ThreatOverride) (string, bool) {
	if _, err := ipset.Parse(o.Value); err == nil {
		return "", false
	}
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(o.Value), "."))
	return d, strings.Contains(d, ".") && HostName(d)
}

// OverrideRanges is what a hidden object holds at a time.
func OverrideRanges(c Config, object string, now time.Time) []ipset.Range {
	t, _ := Threats(c)
	var out []ipset.Range
	for _, o := range List(t.Overrides) {
		r, err := ipset.Parse(o.Value)
		if err != nil || !OverrideActive(o, now) {
			continue
		}
		in := []string{ThreatBlocked}
		if o.Action == api.ThreatOverrideActionAllow {
			in = []string{ThreatAllowed}
			if l := List(o.Lists); len(l) > 0 {
				in = nil
				for _, n := range l {
					in = append(in, ThreatAllowedFrom(n))
				}
			}
		}
		if slices.Contains(in, object) {
			out = append(out, r)
		}
	}
	return ipset.Merge(out)
}

// ThreatObjects lists the hidden objects that the overrides of c need.
func ThreatObjects(c Config) []string {
	t, _ := Threats(c)
	var out []string
	add := func(n string) {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	for _, o := range List(t.Overrides) {
		if _, err := ipset.Parse(o.Value); err != nil {
			continue
		}
		switch l := List(o.Lists); {
		case o.Action != api.ThreatOverrideActionAllow:
			add(ThreatBlocked)
		case len(l) == 0:
			add(ThreatAllowed)
		default:
			for _, n := range l {
				if slices.Contains(List(t.Lists), n) {
					add(ThreatAllowedFrom(n))
				}
			}
		}
	}
	return out
}

func withThreatObjects(c Config) Config {
	if l := ThreatObjects(c); len(l) > 0 {
		c.Addresses = slices.Clone(c.Addresses)
		for _, n := range l {
			c.Addresses = append(c.Addresses, api.Address{Name: n, Type: api.AddressTypeStatic})
		}
	}
	return c
}

// ThreatRule is how a list is used, also when nothing is set.
func ThreatRule(c Config, list string) api.ThreatRule {
	t, _ := Threats(c)
	r := api.ThreatRule{List: list}
	for _, x := range List(t.Rules) {
		if x.List == list {
			r = x
		}
	}
	if r.Action == nil || *r.Action == "" {
		r.Action = Ptr(api.ThreatRuleActionBlock)
	}
	if r.Direction == nil || *r.Direction == "" {
		r.Direction = Ptr(api.ThreatRuleDirectionBoth)
	}
	return r
}

func privateRange(r ipset.Range) bool {
	for _, a := range []netip.Addr{r.From, r.To} {
		if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
			return true
		}
	}
	return false
}

func (v *checker) threatRules(t api.ThreatBlocking, known map[string]api.Address, zones map[string]api.Zone) {
	seen := map[string]bool{}
	for _, r := range List(t.Rules) {
		p := func(f string) []string { return at("threatBlocking", "rules", r.List, f) }
		refs(v, known, "address object", []string{r.List}, p("list"))
		refs(v, zones, "zone", List(r.Zones), p("zones"))
		if seen[r.List] {
			v.add(p("list"), "There is another rule for %q", r.List)
		}
		seen[r.List] = true
		if r.Action != nil && *r.Action != "" && !r.Action.Valid() {
			v.add(p("action"), "Choose block, alert or log")
		}
		if r.Direction != nil && *r.Direction != "" && !r.Direction.Valid() {
			v.add(p("direction"), "Choose both, in or out")
		}
	}
	dns := v.c.DnsFilter != nil && Bool(v.c.DnsFilter.Enabled)
	values := map[string]bool{}
	for _, o := range List(t.Overrides) {
		p := func(f string) []string { return at("threatBlocking", "overrides", o.Value, f) }
		key := strings.ToLower(o.Value)
		if !o.Action.Valid() {
			v.add(p("action"), "Choose allow or block")
		}
		if r, err := ipset.Parse(o.Value); err == nil {
			key = r.String()
			if r == ipset.FromPrefix(netip.PrefixFrom(r.From, 0)) {
				v.add(p("value"), "This is the whole internet")
			} else if o.Action == api.ThreatOverrideActionBlock && privateRange(r) {
				v.add(p("value"), "Private addresses are never blocked here. Use a policy or quarantine")
			}
		} else if d, ok := OverrideDomain(o); !ok {
			v.add(p("value"), "Enter an IP address, network, range or domain")
		} else {
			key = d
			if !dns && !Bool(o.Disabled) {
				v.add(p("value"), "A domain needs the DNS filter. Turn it on, or turn this entry off")
			}
			if len(List(o.Lists)) > 0 {
				v.add(p("lists"), "Only an address can be allowed for single lists")
			}
		}
		if values[key] {
			v.add(p("value"), "There is another entry for %s", key)
		}
		values[key] = true
		refs(v, known, "address object", List(o.Lists), p("lists"))
		if o.Action == api.ThreatOverrideActionBlock && len(List(o.Lists)) > 0 {
			v.add(p("lists"), "Only an entry that allows can be for single lists")
		}
		for f, s := range map[string]string{"reason": Str(o.Reason), "by": Str(o.By)} {
			if len([]rune(s)) > 200 || strings.ContainsFunc(s, unicode.IsControl) {
				v.add(p(f), "Use one line with at most 200 characters")
			}
		}
	}
	for _, l := range List(t.Lists) {
		if l == ThreatOverrides && len(values) > 0 {
			v.add(at("threatBlocking", "lists"), "The name %q is taken by the overrides. Rename this address object", l)
		}
	}
}
