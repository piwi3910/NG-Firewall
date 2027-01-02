package review

import (
	"encoding/json"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Way says how people get to the web interface or the command line.
type Way int

// The ways in.
const (
	Closed Way = iota
	Some       // for some addresses, people or hours
	Open
)

// Managed tells for each interface how people behind it get to the web
// interface and to SSH of the firewall. Interfaces without a way in are left out.
func Managed(c model.Config) map[string][2]Way {
	r := newReviewer(c, Facts{})
	out := map[string][2]Way{}
	for _, z := range c.Zones {
		ways := [2]Way{
			r.way(z.Name, model.WebPort(r.c), api.ZoneAccessHttps),
			r.way(z.Name, 22, api.ZoneAccessSsh),
		}
		if ways == [2]Way{} {
			continue
		}
		for _, i := range z.Interfaces {
			if model.Usable(c, i) {
				out[i] = ways
			}
		}
	}
	return out
}

var everywhere = func() (a model.Addresses) {
	for _, s := range []string{"0.0.0.0/0", "::/0"} {
		r, _ := ipset.Parse(s)
		a.Ranges = append(a.Ranges, r)
	}
	return a
}()

// entrance lists the policies about a port of the firewall, in order.
func (r *reviewer) entrance(zone string, port int) []api.Policy {
	return slices.DeleteFunc(slices.Clone(r.policies), func(p api.Policy) bool {
		decides := p.Action == api.PolicyActionAllow || p.Action == api.PolicyActionDeny || p.Action == api.PolicyActionReject
		return !decides || p.From != zone || p.To != model.Firewall || !model.DecidesAbout(r.c, p, api.ServiceProtocolTcp, port)
	})
}

// way is careful: when it is not sure that somebody gets in, it says Closed.
func (r *reviewer) way(zone string, port int, service api.ZoneAccess) Way {
	best, all := Closed, true // all is false once somebody was refused
	var refused []string      // address objects
	for _, p := range r.entrance(zone, port) {
		names := model.List(p.Sources)
		from := model.AddressesOf(r.c, names)
		others := len(model.List(p.Users))+len(model.List(p.Destinations))+len(model.List(p.Tags))+len(model.List(p.Apps))+len(model.List(p.During)) > 0
		if p.Action != api.PolicyActionAllow {
			all = false
			if others {
				continue
			}
			if refused = append(refused, names...); from.Any || model.AddressesOf(r.c, refused).Holds(everywhere) {
				return best
			}
			continue
		}
		if !from.Any && len(from.Names)+len(from.Ranges) == 0 || len(refused) > 0 && model.AddressesOf(r.c, refused).Holds(from) {
			continue // nobody is left for it
		}
		if best = Some; all && !others && (from.Any || from.Holds(everywhere)) {
			return Open
		}
	}
	for _, z := range r.c.Zones {
		if z.Name == zone && slices.Contains(model.List(z.Access), service) {
			if all {
				return Open
			}
			return Some
		}
	}
	return best
}

// Entrance describes who gets to the web interface and SSH, so that two
// configurations can be compared. It changes with everything that matters for
// that, also inside the objects that policies name.
func Entrance(c model.Config) string {
	r := newReviewer(c, Facts{})
	out := []any{Managed(c)}
	for _, z := range c.Zones {
		for _, a := range []api.ZoneAccess{api.ZoneAccessHttps, api.ZoneAccessSsh} {
			out = append(out, z.Name, slices.Contains(model.List(z.Access), a))
		}
		for _, port := range []int{model.WebPort(r.c), 22} {
			for _, p := range r.entrance(z.Name, port) {
				out = append(out, z.Name, port, p.Action, p.Users, p.Apps, p.Tags, p.During)
				for _, l := range [][]string{model.List(p.Sources), model.List(p.Destinations)} {
					a := model.AddressesOf(c, l)
					out = append(out, a)
					for _, o := range c.Addresses {
						if a.Names[o.Name] {
							out = append(out, o)
						}
					}
				}
				if len(model.List(p.Tags)) > 0 {
					out = append(out, c.Tags, c.Tagging)
				}
				if len(model.List(p.During)) > 0 {
					out = append(out, c.TimeRanges)
				}
				if len(model.List(p.Apps)) > 0 {
					out = append(out, c.Apps)
				}
			}
		}
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// narrowed reports whether p is only about some of the traffic of its zone.
func (r *reviewer) narrowed(p api.Policy) bool {
	return len(model.List(p.Users))+len(model.List(p.Destinations))+len(model.List(p.Tags))+len(model.List(p.Apps)) > 0 ||
		!model.AddressesOf(r.c, model.List(p.Sources)).Holds(everywhere)
}

// locksOut reports whether a change closes the last way in.
func locksOut(c model.Config, change func(*model.Config)) bool {
	next := model.Clone(c)
	change(&next)
	return LocksOut(c, next)
}

// LocksOut reports whether going from old to next closes the last way in.
func LocksOut(old, next model.Config) bool { return len(Managed(old)) > 0 && len(Managed(next)) == 0 }
