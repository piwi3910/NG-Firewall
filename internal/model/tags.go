package model

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// TagMask has the bits of a connection mark with the number of its tag.
const TagMask = 0x00000fff

// Tag finds a tag by its name.
func Tag(c Config, name string) (api.Tag, bool) {
	for _, t := range List(c.Tags) {
		if t.Name == name {
			return t, true
		}
	}
	return api.Tag{}, false
}

// TagOfMark names the tag of a connection with this mark, or is empty.
func TagOfMark(c Config, mark uint32) string {
	for _, t := range List(c.Tags) {
		if n := mark & TagMask; n != 0 && n == uint32(t.Number) {
			return t.Name
		}
	}
	return ""
}

// RouteNumber is the number of a tag in routing protocols.
func RouteNumber(t api.Tag) int64 {
	if t.RouteNumber != nil {
		return *t.RouteNumber
	}
	return int64(t.Number)
}

// ActiveTagRules lists the tagging rules that are on.
func ActiveTagRules(c Config) []api.TagRule {
	return slices.DeleteFunc(slices.Clone(List(c.Tagging)), func(r api.TagRule) bool { return Bool(r.Disabled) })
}

var communityRE = regexp.MustCompile(`^(\d{1,5}):(\d{1,5})$`)

func (v *checker) tags() {
	c := v.c
	numbers, routeNumbers, communities := map[int]string{}, map[int64]string{}, map[string]string{}
	tags := keys(v, "tags", List(c.Tags), func(t api.Tag) string { return t.Name }, nameRE, nameRule)
	for _, t := range List(c.Tags) {
		p := func(f string) []string { return at("tags", t.Name, f) }
		if t.Number < 1 || t.Number > TagMask {
			v.add(p("number"), "Give the tag a number from 1 to %d", TagMask)
		} else if other, dup := numbers[t.Number]; dup {
			v.add(p("number"), "%d is the number of %s already", t.Number, other)
		}
		numbers[t.Number] = t.Name
		field := "number"
		if t.RouteNumber != nil {
			field = "routeNumber"
			if *t.RouteNumber < 1 || *t.RouteNumber > 1<<32-1 {
				v.add(p(field), "Use a number from 1 to 4294967295")
			}
		}
		n := RouteNumber(t)
		if other, dup := routeNumbers[n]; dup && numbers[t.Number] == t.Name && other != t.Name {
			v.add(p(field), "Routes with the number %d belong to %s already", n, other)
		}
		routeNumbers[n] = t.Name
		if t.Dscp != nil && *t.Dscp != "" && !t.Dscp.Valid() {
			v.add(p("dscp"), "%q is not a priority", *t.Dscp)
		}
		if s := Str(t.Community); s != "" {
			m := communityRE.FindStringSubmatch(s)
			if m == nil || !sixteenBits(m[1]) || !sixteenBits(m[2]) {
				v.add(p("community"), "%q is not a community, such as 65001:100", s)
			} else if other, dup := communities[s]; dup {
				v.add(p("community"), "%s stands for %s already", s, other)
			}
			communities[s] = t.Name
		}
	}
	use := func(l *[]string, path ...string) { refs(v, tags, "tag", List(l), path) }
	one := func(s *string, path ...string) {
		if Str(s) != "" {
			ref(v, tags, "tag", *s, path)
		}
	}

	zones := byKey(c.Zones, func(z api.Zone) string { return z.Name })
	svcs := byKey(c.Services, func(s api.Service) string { return s.Name })
	_, addrs := named(v)
	keys(v, "tagging", List(c.Tagging), func(r api.TagRule) string { return r.Name }, nameRE, nameRule)
	for _, r := range List(c.Tagging) {
		p := func(f string) []string { return at("tagging", r.Name, f) }
		if Str(r.From) != "" {
			ref(v, zones, "zone", *r.From, p("from"))
		}
		refs(v, addrs, "address object", List(r.Sources), p("sources"))
		refs(v, addrs, "address object", List(r.Destinations), p("destinations"))
		refs(v, svcs, "service", List(r.Services), p("services"))
		for _, d := range List(r.Dscp) {
			if !d.Valid() {
				v.add(p("dscp"), "%q is not a priority", d)
			}
		}
		ref(v, tags, "tag", r.Tag, p("tag"))
	}
	for _, r := range c.Policies {
		use(r.Tags, "policies", r.Name, "tags")
		one(r.SetTag, "policies", r.Name, "setTag")
	}
	for _, r := range List(c.PolicyRoutes) {
		use(r.Tags, "policyRoutes", r.Name, "tags")
	}
	for _, r := range c.SourceNat {
		use(r.Tags, "sourceNat", r.Name, "tags")
		if _, _, prefix := PrefixNat(r); prefix && len(List(r.Tags)) > 0 {
			v.add(at("sourceNat", r.Name, "tags"), "Translating whole networks one to one works in both directions, so it cannot depend on a tag")
		}
	}
	for _, r := range c.DestinationNat {
		use(r.Tags, "destinationNat", r.Name, "tags")
	}
	for _, l := range List(c.DeviceLimits) {
		use(l.Tags, "deviceLimits", l.Name, "tags")
	}
	for _, t := range RoutingTables(c) {
		var base []string
		if t.Vrf != "" {
			base = at("vrfs", t.Vrf)
		}
		for _, r := range t.Routes {
			one(r.Tag, join(base, "routes", r.Destination, "tag")...)
		}
		for _, x := range []struct {
			name string
			tags *[]string
		}{{"bgp", t.Bgp.RedistributeTags}, {"ospf", t.Ospf.RedistributeTags}, {"isis", t.Isis.RedistributeTags}, {"rip", t.Rip.RedistributeTags}} {
			use(x.tags, join(base, "routing", x.name, "redistributeTags")...)
		}
		if t.HasRip() {
			for _, x := range List(c.Tags) {
				if RouteNumber(x) > 65535 {
					v.add(at("tags", x.Name, "routeNumber"), "RIP carries numbers up to 65535 only")
				}
			}
		}
		for _, n := range List(t.Bgp.Neighbors) {
			p := func(f string) []string { return join(base, "routing", "bgp", "neighbors", n.Address, f) }
			one(n.Tag, p("tag")...)
			use(n.AnnounceTags, p("announceTags")...)
			use(n.AcceptTags, p("acceptTags")...)
			for _, x := range List(n.AcceptTags) {
				if t, ok := tags[x]; ok && Str(t.Community) == "" {
					v.add(p("acceptTags"), "Give the tag %s a BGP community, so routes from a neighbor can carry it", x)
				}
			}
		}
	}
	v.liveObjects(tags, zones)
}

func sixteenBits(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n <= 65535
}

// liveObjects checks the address objects that follow something else.
func (v *checker) liveObjects(tags map[string]api.Tag, zones map[string]api.Zone) {
	devices := byKey(v.c.Devices, func(d api.Device) string { return d.Name })
	people := map[string]bool{}
	for _, u := range v.c.Users {
		people[u.Name] = true
	}
	for _, g := range v.c.Groups {
		people[g.Name] = true
	}
	for _, a := range v.c.Addresses {
		follow := func(typ api.AddressType, field, what string, l *[]string, check func(path []string)) {
			p := at("addresses", a.Name, field)
			switch {
			case a.Type == typ && len(List(l)) == 0:
				v.add(p, "Add a %s", what)
			case a.Type == typ:
				check(p)
			case len(List(l)) > 0:
				v.add(p, "A %s object has no %s", a.Type, field)
			}
		}
		follow(api.AddressTypeZone, "zones", "zone", a.Zones, func(p []string) { refs(v, zones, "zone", *a.Zones, p) })
		if a.Type != api.AddressTypeDevice || len(List(a.Devices)) > 0 || len(List(a.Kinds))+len(List(a.Systems)) == 0 {
			follow(api.AddressTypeDevice, "devices", "device", a.Devices, func(p []string) { refs(v, devices, "device", *a.Devices, p) })
		}
		follow(api.AddressTypeUser, "users", "user or group", a.Users, func(p []string) { refs(v, people, "user or group", *a.Users, p) })
		follow(api.AddressTypeTag, "tags", "tag", a.Tags, func(p []string) { refs(v, tags, "tag", *a.Tags, p) })
		var countries *[]string
		for _, x := range List(a.Countries) {
			countries = Ptr(append(List(countries), string(x)))
		}
		follow(api.AddressTypeCountry, "countries", "country", countries, func(p []string) {
			for _, x := range *a.Countries {
				if !x.Valid() {
					v.add(p, "%q is not a country. Use two capital letters, such as BE", x)
				}
			}
		})
	}
	// A tag object has the destinations of routes, so a route to one would
	// define itself.
	_, addrs := named(v)
	for _, t := range RoutingTables(v.c) {
		for _, r := range t.Routes {
			if ObjectHas(addrs, r.Destination, api.AddressTypeTag) {
				path := at("routes", r.Destination)
				if t.Vrf != "" {
					path = at("vrfs", t.Vrf, "routes", r.Destination)
				}
				v.add(path, "%s follows the destinations of routes, so a route cannot lead to it", r.Destination)
			}
		}
	}
}

// ObjectHas reports whether an object is of a type, or a group with such a member.
func ObjectHas(addrs map[string]api.Address, name string, typ api.AddressType) bool {
	seen := map[string]bool{}
	var has func(string) bool
	has = func(n string) bool {
		a, ok := addrs[n]
		if !ok || seen[n] {
			return false
		}
		seen[n] = true
		return a.Type == typ || a.Type == api.AddressTypeGroup && slices.ContainsFunc(List(a.Members), has)
	}
	return has(name)
}

// MACs lists the hardware addresses of a device in one spelling.
func MACs(d api.Device) []string {
	var out []string
	for _, m := range List(d.Macs) {
		if mac, err := net.ParseMAC(m); err == nil {
			out = append(out, strings.ToLower(mac.String()))
		}
	}
	return out
}
