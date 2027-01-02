package model

import (
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// The steering rules of SD-WAN name tags and bandwidths, which are defined and given to
// traffic elsewhere. Like policies they become policy routes, with one of these names:
//
//	sdwan/RULE         for the tags of a rule
//	POLICY/sdwan/RULE  for a policy that gives a bandwidth of the rule
//
// The second kind comes at the place of its policy. A tag is on a connection before its way
// out is chosen. A bandwidth is not, so the match of the policy has to be repeated there.
const steeringPrefix = "sdwan/"

// SteeringOf names the steering rule that r comes from, or is empty.
func SteeringOf(r api.PolicyRoute) string {
	if n, ok := strings.CutPrefix(r.Name, steeringPrefix); ok {
		return n
	}
	_, n, _ := strings.Cut(r.Name, "/"+steeringPrefix)
	return n
}

// ByTag reports whether r comes from a steering rule for tags.
func ByTag(r api.PolicyRoute) bool { return strings.HasPrefix(r.Name, steeringPrefix) }

// Replaces reports whether r also counts where the routing table knows more than the
// default route. Steering rules never do: a class of traffic goes everywhere, also to other
// inside networks.
func Replaces(r api.PolicyRoute) bool {
	return len(List(r.Destinations)) > 0 && SteeringOf(r) == ""
}

// Passes reports whether r only stands for a policy that decided about its traffic without
// a way out. The policies below are not for that traffic, but steering by tag is.
func Passes(r api.PolicyRoute) bool { return Bool(r.Normal) && Str(r.To) != "" }

// NotSteered lists the interfaces whose traffic steering rules leave alone: the lines,
// because answers have to leave on the same one, and those in a VRF, which lines are not for.
// The kernel shows a packet from there a second time, as if it came from the VRF.
func NotSteered(c Config) []string {
	var out []string
	for _, l := range SdwanLines(c) {
		if !slices.Contains(out, l.Interface) {
			out = append(out, l.Interface)
		}
	}
	vrfOf := VrfOf(c)
	for _, i := range c.Interfaces {
		if vrfOf[i.Name] != "" && !slices.Contains(out, i.Name) {
			out = append(out, i.Name)
		}
	}
	for _, v := range List(c.Vrfs) {
		out = append(out, v.Name)
	}
	return out
}

func steeringRoute(r api.PolicyRoute, name string, s api.SdwanSteering) api.PolicyRoute {
	r.Name = name + steeringPrefix + s.Name
	r.Lines, r.Site, r.Quality, r.Strict = s.Lines, s.Site, s.Quality, s.Strict
	if s.Prefer != nil {
		r.Prefer = ptr(api.PolicyRoutePrefer(*s.Prefer))
	}
	return r
}

// steering lists the rules that are on. None are left to do when they are routes already.
func steering(c Config) []api.SdwanSteering {
	if slices.ContainsFunc(List(c.PolicyRoutes), func(r api.PolicyRoute) bool { return SteeringOf(r) != "" }) {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(List(Sdwan(c).Steering)), func(s api.SdwanSteering) bool { return Bool(s.Disabled) })
}

// steeredBy finds the rule for the bandwidth that p gives, where it can be known in time.
func (l *lowering) steeredBy(p api.Policy) (api.SdwanSteering, bool) {
	n := Str(l.bandwidth(p))
	if n == "" || p.WayOut != nil || p.SendTo != nil || p.To == Firewall || len(List(p.Apps)) > 0 || zoneVrf(l.c, p.From) != "" ||
		p.Action != api.PolicyActionAllow && p.Action != api.PolicyActionContinue {
		return api.SdwanSteering{}, false
	}
	i := slices.IndexFunc(l.steering, func(s api.SdwanSteering) bool { return slices.Contains(List(s.Bandwidths), n) })
	if i < 0 {
		return api.SdwanSteering{}, false
	}
	return l.steering[i], true
}

// bandwidth is what p gives, by itself or through the standard of its zones.
func (l *lowering) bandwidth(p api.Policy) *string {
	if Str(p.Bandwidth) == "" && p.Action == api.PolicyActionAllow && p.To != Firewall {
		p.To = ServersZone(l.c, p)
		if s := standardFor(l.c, p, func(s api.Standard) bool { return Str(s.Bandwidth) != "" }); s != nil {
			return s.Bandwidth
		}
	}
	return p.Bandwidth
}

// byTag makes the routes for tags. They come after those of all policies.
func (l *lowering) byTag() {
	for _, s := range l.steering {
		if len(List(s.Tags)) > 0 {
			l.routes = append(l.routes, steeringRoute(api.PolicyRoute{Tags: s.Tags}, "", s))
		}
	}
}

func (v *checker) steering(lines map[string]api.SdwanLine, qualities map[string]api.SdwanQuality) {
	tags := byKey(List(v.c.Tags), func(t api.Tag) string { return t.Name })
	bandwidths := byKey(List(v.c.Bandwidths), func(b api.Bandwidth) string { return b.Name })
	names, taken := map[string]bool{}, map[string]string{}
	for _, s := range List(Sdwan(v.c).Steering) {
		p := func(f ...string) []string { return append(at("sdwan", "steering", s.Name), f...) }
		if names[s.Name] || !nameRE.MatchString(s.Name) {
			v.add(p(), "Give each steering rule its own name. %s", nameRule)
		}
		names[s.Name] = true
		if len(List(s.Tags))+len(List(s.Bandwidths)) == 0 {
			v.add(p("tags"), "Choose the tags or the bandwidths whose traffic to steer")
		}
		refs(v, tags, "tag", List(s.Tags), p("tags"))
		refs(v, bandwidths, "bandwidth", List(s.Bandwidths), p("bandwidths"))
		for f, l := range map[string][]string{"tags": List(s.Tags), "bandwidths": List(s.Bandwidths)} {
			for _, n := range l {
				if other := taken[f+n]; other != "" && !Bool(s.Disabled) {
					v.add(p(f), "%s already decides about %s", other, n)
				} else if !Bool(s.Disabled) {
					taken[f+n] = s.Name
				}
			}
		}
		v.choosesLines(api.PolicyRoute{Lines: s.Lines, Site: s.Site, Quality: s.Quality}, lines, qualities, func(f string) []string { return p(f) })
		if s.Prefer != nil && !s.Prefer.Valid() {
			v.add(p("prefer"), "%q is not a way to choose", *s.Prefer)
		}
		if len(List(s.Lines)) == 0 && Str(s.Site) == "" {
			v.add(p("lines"), "Choose the lines that this traffic takes, or a hub")
		}
	}
}
