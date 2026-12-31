package diag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/apps"
	"github.com/piwi3910/NG-Firewall/internal/ipset"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
	"github.com/piwi3910/NG-Firewall/internal/render"
)

// Hop is where the routes send an address.
type Hop struct {
	Interface string
	Local     bool // the firewall itself
}

// Route asks the kernel.
func Route(ctx context.Context, to netip.Addr) (Hop, error) {
	out, err := exec.CommandContext(ctx, "ip", "-j", "route", "get", to.String()).Output()
	if err != nil {
		return Hop{}, fmt.Errorf("there is no route to %s", to)
	}
	var rs []struct{ Type, Dev string }
	if err := json.Unmarshal(out, &rs); err != nil || len(rs) == 0 {
		return Hop{}, errors.New("cannot read the routes")
	}
	return Hop{rs[0].Dev, rs[0].Type == "local"}, nil
}

// Question is traffic that somebody asks about.
type Question struct {
	Source, Destination netip.Addr
	Protocol            string
	Port                int
	Hardware            string // address of the network card of the sender, if known
	Interface           string // empty follows the route to the source
	App                 string // empty leaves out the policies that name apps
	Waiting             bool   // the sender did not sign in as a guest
}

// services of the firewall itself, as in the access setting of a zone.
var ownServices = []struct {
	name  api.ZoneAccess
	proto []string
	port  int
}{
	{api.ZoneAccessHttps, []string{"tcp"}, 443}, {api.ZoneAccessSsh, []string{"tcp"}, 22}, {api.ZoneAccessPing, []string{"icmp"}, 0},
	{api.ZoneAccessDns, []string{"tcp", "udp"}, 53}, {api.ZoneAccessNtp, []string{"udp"}, 123},
}

// Policy works out what the rules of c do with new traffic. It follows the
// same order as the rules in internal/render/nft.go.
func Policy(c model.Config, contents objects.Contents, route func(netip.Addr) (Hop, error), q Question) (api.PolicyTestResult, error) {
	res := api.PolicyTestResult{Steps: []string{}}
	contents = render.WithNat64(c, contents)
	step := func(format string, args ...any) { res.Steps = append(res.Steps, fmt.Sprintf(format, args...)) }
	decide := func(action, format string, args ...any) (api.PolicyTestResult, error) {
		res.Action, res.Reason = action, fmt.Sprintf(format, args...)
		return res, nil
	}
	zoneOf := func(iface string) string {
		if iface == model.Nat64Interface {
			return render.Nat64Zone(c)
		}
		for _, z := range c.Zones {
			if slices.Contains(z.Interfaces, iface) {
				return z.Name
			}
		}
		return ""
	}
	within := func(names *[]string, a netip.Addr) bool {
		l := model.List(names)
		return len(l) == 0 || slices.ContainsFunc(l, func(n string) bool {
			return slices.ContainsFunc(contents[n], func(r ipset.Range) bool {
				return r.From.Is4() == a.Is4() && !a.Less(r.From) && !r.To.Less(a)
			})
		})
	}

	in := q.Interface
	if in == "" {
		h, err := route(q.Source)
		if err != nil {
			return res, err
		}
		if h.Local {
			return decide("allow", "The firewall itself sends this. Policies are for traffic through the firewall")
		}
		in = h.Interface
	} else if i, _ := model.FindInterface(c, in); !model.Bool(i.AnySource) {
		if h, err := route(q.Source); err != nil || h.Interface != in {
			step("No best route to the sender leads out of %s. Unless another route does, the packet is dropped as forged. The setting any source of the interface allows it", in)
		}
	}
	from := zoneOf(in)
	if from == "" {
		step("Comes in on %s, which is in no zone", in)
		return decide("deny", "%s is in no zone, so nothing from there is allowed", in)
	}
	res.From = &from
	step("Comes in on %s, zone %s", in, from)

	if t, ok := render.FindThreat(c, contents, in, q.Source, q.Destination); ok {
		step("Threat blocking drops it, because the %s is on the list %s", t.Listed, t.List)
		return decide("deny", "The %s is on the list %s of dangerous addresses. Policies are not asked", t.Listed, t.List)
	}

	dst, port := q.Destination, q.Port
	hop, err := route(dst)
	if err != nil {
		return res, err
	}
	for _, r := range c.DestinationNat {
		if model.Bool(r.Disabled) || r.From != from || string(r.Protocol) != q.Protocol || strings.Contains(r.Target, ":") != dst.Is6() {
			continue
		}
		a, b, err := model.PortRange(r.Port)
		if err != nil || port < a || port > b {
			continue
		}
		if want := model.Str(r.Address); (want != "" && want != dst.String()) || (want == "" && !hop.Local) {
			continue
		}
		t, err := netip.ParseAddr(r.Target)
		if err != nil {
			continue
		}
		dst = t
		if p, _, err := model.PortRange(model.Str(r.TargetPort)); err == nil {
			port = p
		}
		step("Port forward %s sends it to %s port %d", r.Name, dst, port)
		if hop, err = route(dst); err != nil {
			return res, err
		}
		break
	}

	published := ""
	if hop.Local && dst == q.Destination && q.Protocol == "tcp" {
		if l, ok := listener(c, from, in, dst, port); ok {
			names := []string{}
			for _, s := range l.All() {
				names = append(names, s.Name)
			}
			published = strings.Join(names, " or ")
			if sources := l.Sources(); !within(&sources, q.Source) {
				step("Published service %s is not for this sender", published)
				published = ""
			} else {
				step("Goes to the reverse proxy, for the published service %s", published)
				port = l.Local
			}
		}
	}

	if !hop.Local && slices.Contains(model.GuestInterfaces(c), in) {
		g, _ := model.Guests(c)
		switch {
		case !q.Waiting:
			step("The sender signed in as a guest, or does not have to")
		case len(model.List(g.Allow)) > 0 && within(g.Allow, dst):
			step("The sender did not sign in as a guest, but everybody there may reach this address")
		default:
			step("The sender did not sign in as a guest")
			return decide("deny", "Guests in zone %s sign in first. Policies are not asked before that", from)
		}
	}

	catalog := apps.New(model.OwnApps(c))
	if _, ok := catalog.Find(q.App); q.App != "" && !ok {
		return res, fmt.Errorf("there is no app %q", q.App)
	}

	// policy finds the first policy from here to a zone that matches.
	policy := func(to string) bool {
		for _, p := range c.Policies {
			if model.Bool(p.Disabled) || p.From != from || p.To != to {
				continue
			}
			var why []string
			if !within(p.Sources, q.Source) {
				why = append(why, "source")
			}
			if !within(p.Destinations, dst) {
				why = append(why, "destination")
			}
			if !serves(c, model.List(p.Services), q.Protocol, port) {
				why = append(why, "service")
			}
			if users := model.List(p.Users); len(users) > 0 && !isUser(c, contents, p, q) {
				why = append(why, "user, because this sender is not known as "+strings.Join(users, " or "))
			}
			if names := model.List(p.Apps); len(names) > 0 && len(why) == 0 {
				if q.App == "" {
					step("Policy %s decides only for these apps: %s. Test again with an app to include it", p.Name, strings.Join(names, ", "))
					continue
				}
				i, _ := catalog.Find(q.App)
				if found, _ := catalog.Match(names); !slices.Contains(found, i) {
					why = append(why, "app")
				}
			}
			if len(why) > 0 {
				step("Policy %s does not match: %s", p.Name, strings.Join(why, ", "))
				continue
			}
			step("Policy %s matches", p.Name)
			switch model.PolicyIps(c, p) {
			case api.IpsModeDetect:
				step("Intrusion prevention looks at the connection and reports attacks")
			case api.IpsModeBlock:
				step("Intrusion prevention looks at the connection and stops attacks")
			}
			res.Policy = &p.Name
			if p.Action == "allow" {
				sourceNat(c, within, step, from, to, q.Source)
			}
			_, _ = decide(string(p.Action), "Policy %s decides: %s", p.Name, p.Action)
			return true
		}
		return false
	}

	if hop.Local {
		step("Is for the firewall itself")
		if policy(model.Firewall) {
			return res, nil
		}
		if published != "" {
			return decide("allow", "Published service %s answers there. Its own list of sources and the name that the visitor asks for decide as well", published)
		}
		var access []api.ZoneAccess
		for _, z := range c.Zones {
			if z.Name == from && z.Access != nil {
				access = *z.Access
			}
		}
		for _, s := range ownServices {
			if slices.Contains(s.proto, q.Protocol) && s.port == port {
				if slices.Contains(access, s.name) {
					return decide("allow", "Zone %s may use %s on the firewall", from, s.name)
				}
				return decide("deny", "Zone %s has no access to %s on the firewall", from, s.name)
			}
		}
		return decide("deny", "The access settings of zone %s do not include this service of the firewall", from)
	}

	if hop.Interface == model.Nat64Interface {
		step("Is for an IPv4 address, so it is translated on the way")
	}
	to := zoneOf(hop.Interface)
	if to == "" {
		step("Leaves on %s, which is in no zone", hop.Interface)
		return decide("deny", "%s is in no zone, so nothing may go there", hop.Interface)
	}
	res.To = &to
	step("Leaves on %s, zone %s", hop.Interface, to)

	if policy(to) {
		return res, nil
	}
	return decide("deny", "No policy from %s to %s matches, so it is denied", from, to)
}

// listener finds the listener of published services that gets a connection, with
// the same order as the rules.
func listener(c model.Config, zone, in string, dst netip.Addr, port int) (model.Listener, bool) {
	for _, l := range model.Listeners(c) {
		if l.Zone != zone || l.Port != port || l.Address.IsValid() && l.Address != dst {
			continue
		}
		z := c.Zones[slices.IndexFunc(c.Zones, func(z api.Zone) bool { return z.Name == zone })]
		if i, ok := model.FindInterface(c, in); ok && !l.Address.IsValid() && model.Manages(z, port) &&
			slices.ContainsFunc(model.List(i.Addresses), func(a string) bool { p, err := netip.ParsePrefix(a); return err == nil && p.Addr() == dst }) {
			continue // where the zone manages the firewall, the firewall itself answers
		}
		return l, true
	}
	return model.Listener{}, false
}

// isUser reports whether the traffic belongs to the users of p, with the same
// sets as the rules.
func isUser(c model.Config, contents objects.Contents, p api.Policy, q Question) bool {
	return q.Hardware != "" && slices.Contains(render.UserMACs(c, p), q.Hardware) ||
		slices.ContainsFunc(contents[render.PolicyUsers(p.Name)], func(r ipset.Range) bool {
			return r.From.Is4() == q.Source.Is4() && !q.Source.Less(r.From) && !r.To.Less(q.Source)
		})
}

func sourceNat(c model.Config, within func(*[]string, netip.Addr) bool, step func(string, ...any), from, to string, src netip.Addr) {
	for _, r := range c.SourceNat {
		if model.Bool(r.Disabled) || r.To != to || (model.Str(r.From) != "" && *r.From != from) || !within(r.Sources, src) {
			continue
		}
		inside, outside, prefix := model.PrefixNat(r)
		a := model.Str(r.Address)
		switch {
		case prefix && !inside.Contains(src):
			continue
		case !prefix && a != "" && strings.Contains(a, ":") != src.Is6():
			continue
		case !prefix && a == "" && src.Is6() && !model.Bool(r.Ipv6):
			continue
		}
		if a != "" {
			step("Source NAT %s changes the sender to %s", r.Name, a)
		} else if inside.IsValid() {
			step("Source NAT %s changes the network of the sender to %s", r.Name, outside)
		} else {
			step("Source NAT %s changes the sender to the address of the outgoing interface", r.Name)
		}
		return
	}
}

// serves reports whether one of the services includes the traffic.
func serves(c model.Config, names []string, proto string, port int) bool {
	if len(names) == 0 {
		return true
	}
	seen := map[string]bool{}
	var one func(name string) bool
	one = func(name string) bool {
		i := slices.IndexFunc(c.Services, func(s api.Service) bool { return s.Name == name })
		if i < 0 || seen[name] {
			return false
		}
		seen[name] = true
		s := c.Services[i]
		if s.Protocol == api.ServiceProtocolGroup {
			return slices.ContainsFunc(model.List(s.Members), one)
		}
		if string(s.Protocol) != proto {
			return false
		}
		return len(model.List(s.Ports)) == 0 || slices.ContainsFunc(*s.Ports, func(r string) bool {
			a, b, err := model.PortRange(r)
			return err == nil && port >= a && port <= b
		})
	}
	return slices.ContainsFunc(names, one)
}
