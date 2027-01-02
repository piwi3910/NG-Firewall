package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Routes carry the number of their tag from the routing service on, in OSPF and
// RIP also to other routers. BGP has communities instead: they become the tag
// when a route comes in, and are added when it leaves.

func communityList(t api.Tag) string { return "tag-" + t.Name }

// withCommunity lists the tags that BGP can carry.
func withCommunity(c model.Config) []api.Tag {
	return slices.DeleteFunc(slices.Clone(model.List(c.Tags)), func(t api.Tag) bool { return model.Str(t.Community) == "" })
}

func (f *frrText) communities() {
	if slices.ContainsFunc(model.RoutingTables(f.c), model.RoutingIn.HasBgp) {
		for _, t := range withCommunity(f.c) {
			f.line("bgp community-list standard %s seq 5 permit %s", communityList(t), *t.Community)
		}
	}
}

// some keeps the tags that are named, or all.
func some(tags []api.Tag, names *[]string) []api.Tag {
	if len(model.List(names)) == 0 {
		return tags
	}
	return slices.DeleteFunc(slices.Clone(tags), func(t api.Tag) bool { return !slices.Contains(*names, t.Name) })
}

type tagGroup struct {
	tag      *api.Tag // nil for routes without one
	networks []netip.Prefix
}

// static lists the static routes of a table by their tag. FRRouting sees them
// only as routes of the kernel, mixed with those from DHCP and PPPoE.
func (f *frrText) staticGroups(t model.RoutingIn, v4 bool) []tagGroup {
	byTag := map[string]*tagGroup{}
	have := map[netip.Prefix]bool{}
	for _, r := range t.Routes {
		for _, p := range routeNetworks(r, f.contents) {
			if p.Addr().Is4() != v4 || p.Bits() == 0 || have[p] {
				continue
			}
			have[p] = true
			name := model.Str(r.Tag)
			if byTag[name] == nil {
				byTag[name] = &tagGroup{}
				if x, ok := model.Tag(f.c, name); ok {
					byTag[name].tag = &x
				}
			}
			byTag[name].networks = append(byTag[name].networks, p)
		}
	}
	var out []tagGroup
	for _, x := range append([]api.Tag{{}}, model.List(f.c.Tags)...) {
		if g := byTag[x.Name]; g != nil {
			slices.SortFunc(g.networks, func(a, b netip.Prefix) int {
				if c := a.Addr().Compare(b.Addr()); c != 0 {
					return c
				}
				return a.Bits() - b.Bits()
			})
			out = append(out, *g)
		}
	}
	return out
}

func (f *frrText) staticMap(t model.RoutingIn, name string, v4 bool, only *[]string) {
	ip := "ipv6"
	if v4 {
		ip = "ip"
	}
	groups := f.staticGroups(t, v4)
	if len(model.List(only)) > 0 {
		groups = slices.DeleteFunc(groups, func(g tagGroup) bool { return g.tag == nil || !slices.Contains(*only, g.tag.Name) })
	}
	if len(groups) == 0 {
		groups = []tagGroup{{}} // an empty list, which matches nothing
	}
	for i, g := range groups {
		list, set := name, ""
		if g.tag != nil {
			list, set = name+"-"+g.tag.Name, fmt.Sprintf("\n set tag %d", model.RouteNumber(*g.tag))
		}
		f.prefixList(list, v4, g.networks, false)
		f.line("route-map %s permit %d\n match %s address prefix-list %s%s\nexit", name, 10*(i+1), ip, list, set)
	}
}

// taggedMap is the name of the route map for a protocol that announces only
// routes with some tags.
func taggedMap(t model.RoutingIn, into, from string, v4 bool) string {
	n := "6"
	if v4 {
		n = "4"
	}
	return named(t, into+"-"+from+n)
}

// redistributed says what each protocol announces of the others.
func redistributed(t model.RoutingIn) map[string][2]*[]string {
	list := func(l []string) *[]string { return &l }
	return map[string][2]*[]string{
		"bgp":  {list(words(t.Bgp.Redistribute)), t.Bgp.RedistributeTags},
		"ospf": {list(words(t.Ospf.Redistribute)), t.Ospf.RedistributeTags},
		"isis": {list(words(t.Isis.Redistribute)), t.Isis.RedistributeTags},
		"rip":  {list(words(t.Rip.Redistribute)), t.Rip.RedistributeTags},
	}
}

func (f *frrText) taggedMaps(t model.RoutingIn) {
	all := redistributed(t)
	for _, into := range []string{"bgp", "ospf", "isis", "rip"} {
		from, only := *all[into][0], all[into][1]
		if len(model.List(only)) == 0 {
			continue
		}
		for _, word := range from {
			for _, v4 := range []bool{true, false} {
				name := taggedMap(t, into, word, v4)
				if word == "static" {
					f.staticMap(t, name, v4, only)
					continue
				}
				ip, n := "ipv6", "6"
				if v4 {
					ip, n = "ip", "4"
				}
				f.line("route-map %s deny 5\n match %s address prefix-list default%s\nexit", name, ip, n)
				for i, x := range some(model.List(f.c.Tags), only) {
					f.line("route-map %s permit %d\n match tag %d\nexit", name, 10*(i+1), model.RouteNumber(x))
				}
			}
		}
	}
}

// neighborMaps writes what a BGP neighbor may send and gets. It returns whether
// there is a map for each direction.
func (f *frrText) neighborMaps(t model.RoutingIn, n api.BgpNeighbor) (in, out bool) {
	v4 := isV4(n.Address)
	ip := "ipv6"
	if v4 {
		ip = "ip"
	}
	carried := withCommunity(f.c)
	for i, l := range [][]string{model.List(n.Accept), model.List(n.Announce)} {
		// The list is behind a route map, because only then a change to it
		// counts for routes that are already there.
		name := named(t, []string{"accept-", "announce-"}[i]+n.Address)
		networks := ""
		if len(l) > 0 {
			f.prefixList(name, v4, model.PrefixesOf(f.contents, l, v4), true)
			networks = fmt.Sprintf("\n match %s address prefix-list %s", ip, name)
		}
		seq := 0
		permit := func(more ...string) {
			seq += 10
			f.line("route-map %s permit %d%s%s\nexit", name, seq, networks, strings.Join(more, ""))
		}
		set := func(x api.Tag) string { return fmt.Sprintf("\n set tag %d", model.RouteNumber(x)) }
		if i == 0 {
			for _, x := range some(carried, n.AcceptTags) {
				permit("\n match community "+communityList(x), set(x))
			}
			own, tagged := model.Tag(f.c, model.Str(n.Tag))
			switch {
			case len(model.List(n.AcceptTags)) > 0: // nothing else
			case tagged:
				permit(set(own))
			case len(l) > 0 || seq > 0:
				permit()
			}
			in = seq > 0 || len(model.List(n.AcceptTags)) > 0
			continue
		}
		only := len(model.List(n.AnnounceTags)) > 0
		for _, x := range some(model.List(f.c.Tags), n.AnnounceTags) {
			add := ""
			if model.Str(x.Community) != "" {
				add = "\n set community " + *x.Community + " additive"
			} else if !only {
				continue
			}
			permit(fmt.Sprintf("\n match tag %d", model.RouteNumber(x)), add)
		}
		if !only && (len(l) > 0 || seq > 0) {
			permit()
		}
		out = seq > 0 || only
	}
	return in, out
}
