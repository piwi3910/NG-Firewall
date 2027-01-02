package diag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Hop is where the routes send an address.
type Hop struct {
	Interface string
	Local     bool // the firewall itself
	Default   bool // only the default route leads there
}

// System is what a test needs to know about the firewall besides the
// configuration.
type System struct {
	// Route follows the routing table of a VRF, or the main one.
	Route func(to netip.Addr, vrf string) (Hop, error)
	// Up reports whether an interface can carry traffic. Nil means all can.
	Up func(iface string) bool
	// Steering is what SD-WAN chose for the configuration.
	Steering render.Steering
}

// Route asks the kernel.
func Route(ctx context.Context, to netip.Addr, vrf string) (Hop, error) {
	get := func(more ...string) (struct{ Type, Dev, Dst string }, error) {
		args := append([]string{"-j", "route", "get"}, more...)
		if vrf != "" {
			args = append(args, "vrf", vrf)
		}
		var rs []struct{ Type, Dev, Dst string }
		out, err := exec.CommandContext(ctx, "ip", append(args, to.String())...).Output()
		if err != nil {
			return struct{ Type, Dev, Dst string }{}, fmt.Errorf("there is no route to %s", to)
		}
		if err := json.Unmarshal(out, &rs); err != nil || len(rs) == 0 {
			return struct{ Type, Dev, Dst string }{}, errors.New("cannot read the routes")
		}
		return rs[0], nil
	}
	r, err := get()
	if err != nil {
		return Hop{}, err
	}
	hop := Hop{Interface: r.Dev, Local: r.Type == "local"}
	if m, err := get("fibmatch"); err == nil {
		hop.Default = m.Dst == "default"
	}
	return hop, nil
}

// Up asks the kernel.
func Up(iface string) bool {
	i, err := net.InterfaceByName(iface)
	return err == nil && i.Flags&net.FlagUp != 0
}

// Question is traffic that somebody asks about.
type Question struct {
	Source, Destination netip.Addr
	Protocol            string
	Port                int
	Hardware            string // address of the network card of the sender, if known
	Interface           string // empty follows the route to the source
	App                 string // empty leaves out the policies that name apps
	// User is who sends it, with their groups, if somebody signed in says so. Empty
	// goes by the address.
	User    string
	Groups  []string
	Dscp    string // priority in the packets
	Waiting bool   // the sender did not sign in as a guest
	// Isolated has the end that is in quarantine, if one is.
	Isolated netip.Addr
	// Restricted means that it may still use the internet.
	Restricted bool
	Held       []Held // senders that policies block
	Blocked    bool   // everything from the sender is dropped for a while
}

// services of the firewall itself, as in the access setting of a zone.
type ownService struct {
	name  api.ZoneAccess
	proto []string
	port  int
}

// The port of the web interface depends on the configuration.
var ownServices = []ownService{
	{api.ZoneAccessSsh, []string{"tcp"}, 22}, {api.ZoneAccessPing, []string{"icmp"}, 0},
	{api.ZoneAccessDns, []string{"tcp", "udp"}, 53}, {api.ZoneAccessNtp, []string{"udp"}, 123},
}

// who names what an entry of the effective configuration comes from.
func who(name string) string {
	if s, ok := strings.CutPrefix(name, "std/"); ok {
		return "Standard " + s
	}
	if s, ok := strings.CutPrefix(name, "net/"); ok {
		return "Network translation " + s
	}
	return "Policy " + model.PolicyOf(name)
}

// Policy works out what the rules of c do with new traffic. It follows the
// same order as the rules in internal/render/nft.go.
func Policy(c model.Config, contents objects.Contents, sys System, q Question) (api.PolicyTestResult, error) {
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

	// sends reports whether an object has the sender, also by its network card.
	sends := func(names *[]string) bool {
		return within(names, q.Source) || q.Hardware != "" && slices.ContainsFunc(model.List(names), func(n string) bool {
			return slices.Contains(contents.MACs(c, n), q.Hardware)
		})
	}
	tag := ""
	tagged := func(names *[]string) bool {
		return len(model.List(names)) == 0 || slices.Contains(*names, tag)
	}
	setTag := func(what, name, to string) {
		if to != "" {
			tag = to
			res.Tag = &tag
			step("%s %s sets the tag %s", what, name, to)
		}
	}

	vrfOf := model.VrfOf(c)
	in := q.Interface
	if in == "" {
		h, err := sys.Route(q.Source, "")
		if err != nil || h.Default {
			// Better a VRF that knows the network of the sender.
			for _, v := range model.List(c.Vrfs) {
				if x, e := sys.Route(q.Source, v.Name); e == nil && !x.Default {
					h, err = x, nil
					break
				}
			}
		}
		if err != nil {
			return res, err
		}
		if h.Local {
			return decide("allow", "The firewall itself sends this. Policies are for traffic through the firewall")
		}
		in = h.Interface
	} else if i, _ := model.FindInterface(c, in); !model.Bool(i.AnySource) {
		if h, err := sys.Route(q.Source, vrfOf[in]); err != nil || h.Interface != in {
			step("No best route to the sender leads out of %s. Unless another route does, the packet is dropped as forged. The setting any source of the interface allows it", in)
		}
	}
	vrf := vrfOf[in]
	route := func(a netip.Addr) (Hop, error) { return sys.Route(a, vrf) }
	from := zoneOf(in)
	if from == "" {
		step("Comes in on %s, which is in no zone", in)
		return decide("deny", "%s is in no zone, so nothing from there is allowed", in)
	}
	res.From = &from
	step("Comes in on %s, zone %s", in, from)

	if q.Blocked && slices.Contains(model.BlockInterfaces(c), in) {
		step("%s is blocked for a while, because it tried to get in", q.Source)
		return decide("deny", "%s is blocked for a while. Policies are not asked", q.Source)
	}
	for _, h := range q.Held {
		if !h.Holds(q.Source) || len(h.Policy.From) > 0 && !slices.Contains(h.Policy.From, from) {
			continue
		}
		step("%s went over a limit of the policy %s", q.Source, h.Policy.Name)
		return decide("deny", "%s is blocked for a while, because it went over a limit of the policy %s", q.Source, h.Policy.Name)
	}
	if t, ok := render.FindThreat(c, contents, in, q.Source, q.Destination); ok {
		step("Threat blocking drops it, because the %s is on the list %s", t.Listed, t.List)
		return decide("deny", "The %s is on the list %s of dangerous addresses. Policies are not asked", t.Listed, t.List)
	}

	dst, port := q.Destination, q.Port
	for _, r := range model.ActiveTagRules(c) {
		if (model.Str(r.From) != "" && *r.From != from) || !sends(r.Sources) || !within(r.Destinations, dst) || !serves(c, model.List(r.Services), q.Protocol, port) {
			continue
		}
		if l := model.List(r.Dscp); len(l) > 0 && !slices.Contains(l, api.Dscp(q.Dscp)) {
			if q.Dscp == "" {
				step("Tagging rule %s looks only at packets with a certain priority. Test again with a priority to include it", r.Name)
			}
			continue
		}
		setTag("Tagging rule", r.Name, r.Tag)
		break
	}
	hop, err := route(dst)
	if err != nil {
		return res, err
	}
	// The way out is chosen before addresses are translated.
	var way *wayOut
	sender := func(name string, users *[]string) bool {
		return len(model.List(users)) == 0 || isUser(c, contents, api.Policy{Name: model.PolicyOf(name), Users: users}, q)
	}
	now := time.Now()
	prioritized := func(l *[]api.Dscp) bool {
		return len(model.List(l)) == 0 || slices.Contains(*l, api.Dscp(q.Dscp)) || q.Dscp == "" && slices.Contains(*l, api.DscpCs0)
	}
	if !hop.Local {
		way = chooseWay(c, sys, func(r api.PolicyRoute) bool {
			if model.SteeringOf(r) != "" && slices.Contains(model.NotSteered(c), in) {
				return false
			}
			return (r.From == from || r.From == "") && (model.Str(r.To) == "" || *r.To == zoneOf(hop.Interface)) && sender(r.Name, r.Users) && model.Holds(c, r.During, now) && tagged(r.Tags) && prioritized(r.Dscp) && sends(r.Sources) && within(r.Destinations, dst) && serves(c, model.List(r.Services), q.Protocol, port)
		}, dst)
	}
	for _, r := range c.DestinationNat {
		if model.Bool(r.Disabled) || !tagged(r.Tags) || !prioritized(r.Dscp) || r.From != from || !sender(r.Name, r.Users) || !model.Holds(c, r.During, now) || string(r.Protocol) != q.Protocol || strings.Contains(r.Target, ":") != dst.Is6() {
			continue
		}
		if !model.Forwards(c, r, port) || !sends(r.Sources) {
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
		step("%s sends it to %s port %d", who(r.Name), dst, port)
		if hop, err = route(dst); err != nil {
			return res, err
		}
		break
	}

	if way != nil && !hop.Local && (way.all || hop.Default) {
		step("%s", way.step)
		if way.stopped != "" {
			return decide("deny", "%s", way.stopped)
		}
		if way.iface != "" {
			hop = Hop{Interface: way.iface}
		}
	}

	// mismatch says why a policy is not for this traffic.
	mismatch := func(p api.Policy) (why []string) {
		if !tagged(p.Tags) {
			why = append(why, "tag")
		}
		if !prioritized(p.Dscp) {
			why = append(why, "priority mark, because it only looks at "+strings.Join(marksOf(p.Dscp), " or "))
		}
		if !sends(p.Sources) {
			why = append(why, "source")
		}
		if !within(p.Destinations, dst) {
			why = append(why, "destination")
		}
		if !serves(c, model.List(p.Services), q.Protocol, port) {
			why = append(why, "service")
		}
		if !model.Holds(c, p.During, now) {
			why = append(why, "time, because it only holds during "+strings.Join(*p.During, " or "))
		}
		if !sender(p.Name, p.Users) {
			why = append(why, "user, because this sender is not known as "+strings.Join(*p.Users, " or "))
		}
		return why
	}

	published := ""
	if hop.Local && dst == q.Destination && q.Protocol == "tcp" {
		if l, ok := listener(c, from, in, dst, port); ok {
			for _, p := range model.Before(c, l) {
				if len(mismatch(p)) == 0 {
					step("Policy %s matches", p.Name)
					res.Policy = &p.Name
					return decide(string(p.Action), "Policy %s decides: %s", p.Name, p.Action)
				}
			}
			names := []string{}
			for _, s := range l.All() {
				if n := model.PolicyOf(s.Name); !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
			published = strings.Join(names, " or ")
			if sources := l.Sources(); !within(&sources, q.Source) {
				step("Policy %s is not for this sender", published)
				published = ""
			} else {
				step("Policy %s sends it to servers. The firewall answers for them", published)
				port = l.Local
			}
		} else if z := c.Zones[slices.IndexFunc(c.Zones, func(z api.Zone) bool { return z.Name == from })]; port == 443 && model.RedirectsToWeb(c, z) {
			port = model.WebPort(c)
			step("The firewall redirects it to the web interface on port %d", port)
		}
	}

	if q.Isolated.IsValid() {
		q2, _ := model.Quarantine(c)
		other := dst
		if q.Isolated != q.Source {
			other = q.Source
		}
		uplink := func(iface string) bool {
			return slices.ContainsFunc(c.Zones, func(z api.Zone) bool {
				return slices.Contains(model.UplinkZones(c), z.Name) && slices.Contains(z.Interfaces, iface)
			})
		}
		switch {
		case q.Restricted && hop.Local && q.Isolated == q.Source && (port == 53 || port == 123 && q.Protocol == "udp"):
			step("%s is restricted to the internet, but may still use DNS and NTP of the firewall", q.Isolated)
		case q.Restricted && !hop.Local && (uplink(hop.Interface) || uplink(in)):
			step("%s is restricted to the internet, which this is", q.Isolated)
		case hop.Local && slices.Contains(render.QuarantineOpen(c), port) && q.Protocol == "tcp":
			step("%s is in quarantine, but may still manage the firewall if the zone may", q.Isolated)
		case !hop.Local && len(model.List(q2.Allow)) > 0 && within(q2.Allow, other):
			step("%s is in quarantine, but may still reach %s", q.Isolated, other)
		default:
			step("%s is in quarantine", q.Isolated)
			return decide("deny", "%s is in quarantine. Policies are not asked before it is released", q.Isolated)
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
			if model.Bool(p.Disabled) || p.From != from && p.From != "" || p.To != to && p.To != "" {
				continue
			}
			why := mismatch(p)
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
			if p.Guard != nil {
				step("Policy %s drops it if the sender goes over a limit", p.Name)
			}
			if n := model.Str(p.Bandwidth); n != "" && res.Bandwidth == nil && to != model.Firewall {
				res.Bandwidth = &n
				step("Policy %s gives it the bandwidth %s", p.Name, n)
			}
			if p.Action == api.PolicyActionContinue {
				if model.Bool(p.Log) {
					step("Policy %s writes it to the log", p.Name)
				}
				step("Policy %s leaves the decision to the policies below", p.Name)
				continue
			}
			step("Policy %s matches", p.Name)
			switch model.PolicyIps(c, p) {
			case api.IpsModeDetect:
				step("Intrusion prevention looks at the connection and reports attacks")
			case api.IpsModeBlock:
				step("Intrusion prevention looks at the connection and stops attacks")
			}
			if f := model.Str(p.WebFilter); f != "" && p.Action == api.PolicyActionAllow {
				step("Web filter %s then decides by the name of the website. Its page can test a name", f)
			}
			res.Policy = &p.Name
			setTag("Policy", p.Name, model.Str(p.SetTag))
			if p.Action == "allow" {
				sourceNat(c, func(r api.SourceNat) bool {
					// The hardware address is gone when the packet leaves.
					return within(r.Sources, q.Source) && within(r.Destinations, dst) && serves(c, model.List(r.Services), q.Protocol, port) && tagged(r.Tags) && prioritized(r.Dscp) && sender(r.Name, r.Users) && model.Holds(c, r.During, now)
				}, step, from, to, q.Source)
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
			return decide("allow", "Policy %s sends it to its servers. The name that the visitor asks for decides as well", published)
		}
		var access []api.ZoneAccess
		for _, z := range c.Zones {
			if z.Name == from && z.Access != nil {
				access = *z.Access
			}
		}
		for _, s := range append(slices.Clone(ownServices), ownService{api.ZoneAccessHttps, []string{"tcp"}, model.WebPort(c)}) {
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
	if model.Quiet(c, from, to) {
		step("What is blocked between these zones does not go to the log")
	}
	return decide("deny", "No policy from %s to %s matches, so it is denied", from, to)
}

func marksOf(l *[]api.Dscp) []string {
	var out []string
	for _, d := range model.List(l) {
		out = append(out, string(d))
	}
	return out
}

// listener finds the listener of published services that gets a connection, with
// the same order as the rules.
func listener(c model.Config, zone, in string, dst netip.Addr, port int) (model.Listener, bool) {
	for _, l := range model.Listeners(c) {
		if l.Zone != zone || l.Port != port || l.Address.IsValid() && l.Address != dst {
			continue
		}
		z := c.Zones[slices.IndexFunc(c.Zones, func(z api.Zone) bool { return z.Name == zone })]
		if i, ok := model.FindInterface(c, in); ok && !l.Address.IsValid() && model.Manages(c, z, port) &&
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
	if q.User != "" {
		return model.IsAnyOf(c, model.List(p.Users), q.User, q.Groups)
	}
	return q.Hardware != "" && slices.Contains(render.UserMACs(c, p), q.Hardware) ||
		slices.ContainsFunc(contents[render.PolicyUsers(p.Name)], func(r ipset.Range) bool {
			return r.From.Is4() == q.Source.Is4() && !q.Source.Less(r.From) && !r.To.Less(q.Source)
		})
}

func sourceNat(c model.Config, matches func(api.SourceNat) bool, step func(string, ...any), from, to string, src netip.Addr) {
	for _, r := range c.SourceNat {
		if model.Bool(r.Disabled) || r.To != to || (model.Str(r.From) != "" && *r.From != from) || !matches(r) {
			continue
		}
		inside, outside, prefix := model.PrefixNat(r)
		a := model.Str(r.Address)
		if model.Bool(r.Keep) {
			step("%s leaves the sender as it is", who(r.Name))
			return
		}
		switch {
		case prefix && !inside.Contains(src):
			continue
		case !prefix && a != "" && strings.Contains(a, ":") != src.Is6():
			continue
		case !prefix && a == "" && src.Is6() && !model.Bool(r.Ipv6):
			continue
		}
		if a != "" {
			step("%s changes the sender to %s", who(r.Name), a)
		} else if inside.IsValid() {
			step("%s changes the network of the sender to %s", who(r.Name), outside)
		} else {
			step("%s changes the sender to the address of the outgoing interface", who(r.Name))
		}
		return
	}
}

// Serves reports whether one of the services of c includes the traffic. No names
// mean any service.
func Serves(c model.Config, names []string, proto string, port int) bool {
	return serves(c, names, proto, port)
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
