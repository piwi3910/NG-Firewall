package review

import (
	"slices"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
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
			r.way(z.Name, 443, api.ZoneAccessHttps),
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

func (r *reviewer) way(zone string, port int, service api.ZoneAccess) Way {
	if _, ok := r.reaches(zone, api.ServiceProtocolTcp, port, service); ok {
		return Open
	}
	for _, p := range r.policies {
		if p.From != zone || p.To != model.Firewall || !model.PortsOf(r.c, model.List(p.Services)).Has(api.ServiceProtocolTcp, port) {
			continue
		}
		if p.Action == api.PolicyActionAllow {
			return Some
		}
		if !narrowed(p) && len(model.List(p.During)) == 0 && slices.Contains([]api.PolicyAction{api.PolicyActionDeny, api.PolicyActionReject}, p.Action) {
			return Closed
		}
	}
	return Closed
}

// narrowed reports whether p is only about some of the traffic of its zone.
func narrowed(p api.Policy) bool {
	return len(model.List(p.Sources))+len(model.List(p.Users))+len(model.List(p.Destinations))+len(model.List(p.Tags))+len(model.List(p.Apps)) > 0
}

// locksOut reports whether a change closes the last way in.
func locksOut(c model.Config, change func(*model.Config)) bool {
	next := model.Clone(c)
	change(&next)
	return len(Managed(c)) > 0 && len(Managed(next)) == 0
}
