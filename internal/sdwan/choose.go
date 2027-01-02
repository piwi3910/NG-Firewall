package sdwan

import (
	"math"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// target is what gets measured: a line, or a tunnel to a site.
type target struct {
	line   string
	tunnel string
	site   string
}

// candidate is a way that traffic could take.
type candidate struct {
	target
	weight int
}

func (c candidate) way() render.Way {
	return render.Way{Line: c.line, Tunnel: c.tunnel, Weight: c.weight}
}

// memory keeps choices from going back and forth.
type memory struct {
	// goodSince tells since when a way has met a quality without a break. It
	// is zero while the way does not meet it.
	goodSince map[target]map[string]time.Time
	last      map[string]target // the way in use, by policy route and destination
}

func newMemory() memory {
	return memory{map[target]map[string]time.Time{}, map[string]target{}}
}

type chooser struct {
	now       time.Time
	measures  map[target]Measure
	qualities map[string]api.SdwanQuality
	memory    memory
}

func (h *chooser) measure(c candidate) Measure {
	m, ok := h.measures[c.target]
	if !ok {
		return Measure{State: api.SdwanMeasureStateUnmeasured}
	}
	return m
}

// good tells whether c offers a quality. A way that did not has to do so for a
// while before it counts again.
func (h *chooser) good(c candidate, quality string) bool {
	q, asked := h.qualities[quality]
	if !asked {
		return true
	}
	since, known := h.memory.goodSince[c.target][quality]
	if h.memory.goodSince[c.target] == nil {
		h.memory.goodSince[c.target] = map[string]time.Time{}
	}
	if !h.measure(c).meets(q) {
		h.memory.goodSince[c.target][quality] = time.Time{}
		return false
	}
	switch {
	case !known: // nothing bad is known
		h.memory.goodSince[c.target][quality] = h.now.Add(-recovery)
		return true
	case since.IsZero():
		h.memory.goodSince[c.target][quality] = h.now
		return false
	}
	return h.now.Sub(since) >= recovery
}

// choose picks from ways, which are in the order of preference. It returns
// none if no way works, and whether what it returns has the quality.
func (h *chooser) choose(key string, ways []candidate, prefer api.PolicyRoutePrefer, quality string) ([]candidate, bool) {
	var up, good []candidate
	for _, c := range ways {
		ok := h.good(c, quality) // also for ways that are down, so it is remembered
		if h.measure(c).usable() {
			up = append(up, c)
			if ok {
				good = append(good, c)
			}
		}
	}
	if len(up) == 0 {
		delete(h.memory.last, key)
		return nil, false
	}
	set, enough := good, true
	if len(good) == 0 {
		// The least bad one is the one that loses least.
		set, prefer, enough = up, api.PolicyRoutePreferLoss, false
	}
	if prefer == api.PolicyRoutePreferShare {
		// One way for each line, or a line with more tunnels would get more.
		var out []candidate
		for _, c := range set {
			if !slices.ContainsFunc(out, func(o candidate) bool { return o.line == c.line }) {
				out = append(out, c)
			}
		}
		return out, enough
	}
	pick := set[0]
	value, step := func(m Measure) float64 { return m.Latency }, 2.0
	switch prefer {
	case api.PolicyRoutePreferJitter:
		value = func(m Measure) float64 { return m.Jitter }
	case api.PolicyRoutePreferLoss:
		value, step = func(m Measure) float64 { return m.Loss }, 1
	case api.PolicyRoutePreferLatency:
	default:
		value = nil
	}
	if value != nil {
		of := func(c candidate) float64 {
			if m := h.measure(c); m.State == api.SdwanMeasureStateUp {
				return value(m)
			}
			return math.MaxFloat64 // not known yet
		}
		for _, c := range set {
			if of(c) < of(pick) {
				pick = c
			}
		}
		// Only a clear advantage is worth a change.
		if last, ok := h.memory.last[key]; ok {
			if i := slices.IndexFunc(set, func(c candidate) bool { return c.target == last }); i >= 0 {
				if of(set[i])-of(pick) < max(step, of(set[i])/10) {
					pick = set[i]
				}
			}
		}
	}
	h.memory.last[key] = pick.target
	return []candidate{pick}, enough
}

// tunnels picks a way to a site: one that ends there if any works, else
// through a hub. lines limits and orders the lines here.
func (h *chooser) tunnels(key string, w model.SiteWays, lines []api.SdwanLine, prefer api.PolicyRoutePrefer, quality string) ([]candidate, bool) {
	for _, ts := range [][]model.SiteTunnel{w.Direct, w.Through} {
		if out, good := h.choose(key, order(ts, lines), prefer, quality); len(out) > 0 {
			return out, good
		}
	}
	return nil, false
}

func order(ts []model.SiteTunnel, lines []api.SdwanLine) []candidate {
	var out []candidate
	for _, l := range lines {
		for _, t := range ts {
			if t.Line == l.Name {
				out = append(out, candidate{target{t.Line, t.Interface, t.Peer}, t.Weight})
			}
		}
	}
	return out
}

// siteRoute is where the routing table sends traffic for a site, best first.
type siteRoute struct {
	networks []string
	tunnels  []string
}

// decision is everything that follows from the measurements.
type decision struct {
	steering render.Steering
	routes   []siteRoute
	// line takes the place of the default route. Nothing if it is empty.
	line   string
	report []api.SdwanChoice
}

func (h *chooser) decide(c model.Config) decision {
	d := decision{steering: render.Steering{Routes: map[string]render.Choice{}}}
	s := model.Sdwan(c)
	sites := model.OtherSites(c)
	report := func(route, to string, ways []candidate, good bool) {
		r := api.SdwanChoice{To: to, Ways: []string{}, GoodEnough: good}
		if from := (api.PolicyRoute{Name: route}); model.SteeringOf(from) != "" {
			r.Steering = model.Ptr(model.SteeringOf(from))
			if route = model.PolicyOf(route); model.ByTag(from) {
				route = ""
			}
		}
		if route != "" {
			r.PolicyRoute = &route
		}
		for _, w := range ways {
			name := w.line
			if w.tunnel != "" {
				name += " (" + w.tunnel + ")"
				if w.site != to {
					name += " through " + w.site
				}
			}
			r.Ways = append(r.Ways, name)
		}
		d.report = append(d.report, r)
	}
	ways := func(cs []candidate) []render.Way {
		var out []render.Way
		for _, c := range cs {
			out = append(out, c.way())
		}
		return out
	}
	lineWays := func(ls []api.SdwanLine, match func(api.SdwanLine) bool) []candidate {
		var out []candidate
		for _, l := range ls {
			if match(l) {
				w := 1
				if l.Weight != nil {
					w = *l.Weight
				}
				out = append(out, candidate{target{line: l.Name}, w})
			}
		}
		return out
	}

	all := model.LinesOf(c, api.PolicyRoute{Site: model.Ptr("any")})
	for _, w := range sites {
		// Every tunnel gets a route, so traffic for a site never leaves for
		// the internet. The best one comes first.
		pick, good := h.tunnels("/"+w.Site, w, all, api.PolicyRoutePreferOrder, model.Str(s.SiteQuality))
		report("", w.Site, pick, good)
		r := siteRoute{}
		for _, p := range w.Networks {
			r.networks = append(r.networks, p.String())
		}
		for _, c := range slices.Concat(pick, order(w.Direct, all), order(w.Through, all)) {
			if !slices.Contains(r.tunnels, c.tunnel) {
				r.tunnels = append(r.tunnels, c.tunnel)
			}
		}
		d.routes = append(d.routes, r)
	}
	if ls := model.DefaultLines(c); len(ls) > 0 {
		pick, good := h.choose("/", lineWays(ls, func(api.SdwanLine) bool { return true }), api.PolicyRoutePreferOrder, "")
		if len(pick) > 0 {
			d.line = pick[0].line
		}
		report("", "internet", pick, good)
	}

	for _, r := range model.List(c.PolicyRoutes) {
		if !model.Steered(r) {
			continue
		}
		prefer, quality, lines := api.PolicyRoutePreferOrder, model.Str(r.Quality), model.LinesOf(c, r)
		if r.Prefer != nil {
			prefer = *r.Prefer
		}
		if hub := model.Str(r.Site); hub != "" {
			var pick []candidate
			good := false
			if i := slices.IndexFunc(sites, func(w model.SiteWays) bool { return w.Site == hub }); i >= 0 {
				ts := order(sites[i].Direct, lines)
				if pick, good = h.choose(r.Name+"/", ts, prefer, quality); len(pick) == 0 && model.Bool(r.Strict) {
					pick = ts[:min(len(ts), 1)]
				}
			}
			d.steering.Routes[r.Name] = render.Choice{Everything: ways(pick)}
			report(r.Name, hub, pick, good)
			continue
		}
		x := render.Choice{Sites: map[string][]render.Way{}}
		for _, w := range sites {
			pick, good := h.tunnels(r.Name+"/"+w.Site, w, lines, prefer, quality)
			if ts := append(order(w.Direct, lines), order(w.Through, lines)...); len(pick) == 0 && model.Bool(r.Strict) {
				pick = ts[:min(len(ts), 1)]
			}
			x.Sites[w.Site] = ways(pick)
			report(r.Name, w.Site, pick, good)
		}
		internet := func(key string, match func(api.SdwanLine) bool) ([]candidate, bool) {
			ls := lineWays(lines, match)
			if len(ls) == 0 {
				return nil, false
			}
			pick, good := h.choose(r.Name+key, ls, prefer, quality)
			if len(pick) == 0 && model.Bool(r.Strict) {
				pick = ls[:1] // never another way than the ones chosen
			}
			report(r.Name, "internet", pick, good)
			return pick, good
		}
		four, _ := internet("/4", func(l api.SdwanLine) bool { return !model.Gateway(l).Is6() })
		// The IPv6 addresses inside belong to one provider, and others drop
		// them. So only lines set up for IPv6 take part, or all if the traffic
		// must not leave another way.
		x.Internet4 = ways(four)
		if slices.ContainsFunc(lines, func(l api.SdwanLine) bool { return model.Gateway(l).Is6() }) {
			six, _ := internet("/6", func(l api.SdwanLine) bool { return model.Gateway(l).Is6() })
			x.Internet6 = ways(six)
		} else if model.Bool(r.Strict) {
			for _, w := range four {
				if l := lines[slices.IndexFunc(lines, func(l api.SdwanLine) bool { return l.Name == w.line })]; !model.Gateway(l).IsValid() {
					x.Internet6 = append(x.Internet6, w.way())
				}
			}
		}
		d.steering.Routes[r.Name] = x
	}

	hubs := map[string]bool{}
	for _, l := range model.Overlay(c) {
		hubs[l.Name] = l.Hub > 0
	}
	for _, w := range sites {
		for _, t := range w.Direct {
			if h.measure(candidate{target: target{t.Line, t.Interface, t.Peer}}).usable() {
				continue
			}
			dead := render.Dead{Tunnel: t.Interface, Site: w.Site}
			if hubs[t.Interface] {
				dead.Site = ""
			}
			d.steering.Dead = append(d.steering.Dead, dead)
		}
	}
	return d
}
