package review

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// Long enough is a month, so that what runs once a month was seen.
const longEnough = 30 * 24 * time.Hour

// match is what a policy is about, looked up once.
type match struct {
	api.Policy
	to            string
	sources, dest model.Addresses
	ports         model.Ports
	same          string // everything the policy does, and all conditions that are not looked up
}

// plain reports whether a policy only matches by what match looks up. Traffic for
// a server matches by the address of the firewall, so it is another matter.
func (m *match) plain() bool { return m.SendTo == nil && m.From != "" && m.to != "" }

func (m *match) decides() bool {
	return m.Action == api.PolicyActionAllow || m.Action == api.PolicyActionDeny || m.Action == api.PolicyActionReject
}

// within reports whether l narrows no less than outer, by names.
func within(outer, l []string) bool {
	return len(outer) == 0 || len(l) > 0 && !slices.ContainsFunc(l, func(s string) bool { return !slices.Contains(outer, s) })
}

// holds reports whether m surely matches everything that o matches.
func (m *match) holds(o *match) bool {
	return m.plain() && o.plain() && m.From == o.From && m.to == o.to &&
		within(model.List(m.Apps), model.List(o.Apps)) && within(model.List(m.Users), model.List(o.Users)) &&
		within(model.List(m.Tags), model.List(o.Tags)) && within(model.List(m.During), model.List(o.During)) &&
		m.ports.Holds(o.ports) && m.sources.Holds(o.sources) && m.dest.Holds(o.dest)
}

// meets reports whether one connection can match both.
func (m *match) meets(o *match) bool {
	zone := func(a, b string) bool { return a == "" || b == "" || a == b }
	return zone(m.From, o.From) && zone(m.to, o.to) && m.ports.Meets(o.ports) && m.sources.Meets(o.sources) && (m.SendTo != nil || o.SendTo != nil || m.dest.Meets(o.dest))
}

// fields of a policy that say what it matches. The others say what it does, also
// those that this package does not know.
var conditions = []string{"from", "to", "sources", "destinations", "services", "apps", "users", "tags", "during"}

func fields(p api.Policy) map[string]any {
	b, _ := json.Marshal(p)
	var t map[string]any
	_ = json.Unmarshal(b, &t)
	delete(t, "name")
	delete(t, schema.ID)
	delete(t, "description")
	for k, v := range t {
		if l, ok := v.([]any); v == nil || v == "" || v == false || ok && len(l) == 0 {
			delete(t, k)
		}
	}
	return t
}

func does(p api.Policy) string {
	t := fields(p)
	for _, k := range conditions {
		delete(t, k)
	}
	b, _ := json.Marshal(t)
	return string(b)
}

func (r *reviewer) advise() {
	list := []*match{}
	cache := map[string]model.Addresses{}
	addresses := func(names []string) model.Addresses {
		k := strings.Join(names, " ")
		if _, ok := cache[k]; !ok {
			cache[k] = model.AddressesOf(r.c, names)
		}
		return cache[k]
	}
	for _, p := range r.policies {
		list = append(list, &match{Policy: p, to: model.ServersZone(r.c, p), sources: addresses(model.List(p.Sources)), dest: addresses(model.List(p.Destinations)), ports: model.PortsOf(r.c, model.List(p.Services)), same: does(p)})
	}
	told := r.neverReached(list)
	r.repeated(list, told)
	r.emptyObjects(told)
	r.unused(list, told)
	r.wide(list, told)
	r.joinable(list, told)
	r.turnedOff()
	r.unusedObjects()
}

func (r *reviewer) policyFinding(name string, f found) {
	r.check = check{name: name}
	r.add(f)
}

func remove(name string) func(c *model.Config) {
	return func(c *model.Config) {
		c.Policies = slices.DeleteFunc(slices.Clone(c.Policies), func(p api.Policy) bool { return p.Name == name })
	}
}

// neverReached finds policies whose traffic an earlier one decides already. It
// returns the names of those it found.
func (r *reviewer) neverReached(list []*match) map[string]bool {
	told := map[string]bool{}
	for i, p := range list {
		if strings.Contains(p.Name, ".") {
			continue // the rule set can be right elsewhere
		}
		for _, q := range list[:i] {
			if !q.decides() || !q.holds(p) {
				continue
			}
			told[p.Name] = true
			f := found{of: p.Name, path: r.where(p.Name)}
			name := q.Name
			move := func(c *model.Config) {
				from, to := at(c, p.Name), at(c, name)
				if from > to && to >= 0 {
					x := c.Policies[from]
					c.Policies = slices.Insert(slices.Delete(slices.Clone(c.Policies), from, from+1), to, x)
				}
			}
			applying, _, _ := strings.Cut(name, ".")
			switch blocks := q.Action != api.PolicyActionAllow; {
			case p.Action == api.PolicyActionContinue:
				f.importance, f.title = low, "Policy "+p.Name+" is never reached"
				f.text = name + " stands above it and decides all its traffic. Move it above " + name + "."
				f.fix = "Move it above " + applying
				name = applying
				f.do = move
			case p.Action == q.Action || blocks && p.Action != api.PolicyActionAllow:
				f.importance, f.title = low, "Policy "+p.Name+" is not needed"
				f.text = name + " stands above it and decides all its traffic in the same way. What else " + p.Name + " says has no effect."
				f.fix, f.do = "Delete it", remove(p.Name)
			default:
				f.importance, f.title = medium, "Policy "+p.Name+" never allows anything"
				f.text = name + " stands above it and blocks all its traffic."
				if !blocks {
					f.importance, f.title = high, "Policy "+p.Name+" never blocks anything"
					f.text = name + " stands above it and allows all its traffic."
				}
				if p.holds(q) {
					f.text += " Both are about the same traffic, so delete the one that is wrong."
				} else {
					f.text += " Move it above " + name + " if it is an exception, or delete it."
					f.fix = "Move it above " + applying
					name = applying
					f.do = move
				}
			}
			r.policyFinding("never-reached", f)
			break
		}
	}
	return told
}

// repeated finds policies that could go because a later one does the same.
func (r *reviewer) repeated(list []*match, told map[string]bool) {
	for i, p := range list {
		if told[p.Name] || strings.Contains(p.Name, ".") || !p.decides() {
			continue
		}
		for _, q := range list[i+1:] {
			if q.decides() && q.same == p.same && q.holds(p) && !told[q.Name] {
				if r.tooOpen(q.Name) {
					break // the wide one should go, not the narrow one
				}
				told[p.Name] = true
				r.policyFinding("repeated", found{of: p.Name, importance: low, title: "Policy " + p.Name + " is not needed", path: r.where(p.Name),
					text: q.Name + " further down does the same for this traffic and more, and nothing in between is about it.", fix: "Delete it", do: remove(p.Name)})
				break
			}
			if q.same != p.same && q.meets(p) {
				break
			}
		}
	}
}

// tooOpen reports whether the security check wants a policy to allow less.
func (r *reviewer) tooOpen(name string) bool {
	return slices.ContainsFunc(r.findings, func(f Finding) bool {
		return f.Path != nil && slices.Contains([]string{"open-to-internet", "dangerous-port", "no-limits-inside"}, f.Check) && slices.Equal(*f.Path, r.where(name))
	})
}

func (r *reviewer) emptyObjects(told map[string]bool) {
	for _, p := range r.policies {
		for k, l := range map[string][]string{"sources": model.List(p.Sources), "destinations": model.List(p.Destinations)} {
			if told[p.Name] || len(l) == 0 || slices.ContainsFunc(l, func(n string) bool { return !r.facts.Empty[n] }) {
				continue
			}
			told[p.Name] = true
			r.policyFinding("empty-object", found{of: p.Name, importance: medium, title: "Policy " + p.Name + " matches nobody now", path: r.where(p.Name, k),
				text: words(l) + " should fill by itself, but is empty. The page Address objects shows why."})
		}
	}
}

func day(t time.Time) string { return t.Local().Format("2 January 2006") }

// unused finds policies that let through traffic that nobody sends any more. One
// that blocks can be right without ever matching.
func (r *reviewer) unused(list []*match, told map[string]bool) {
	for _, p := range list {
		u, known := r.facts.Usage[p.Name]
		if !known || !u.Counted || told[p.Name] || p.Action != api.PolicyActionAllow || strings.Contains(p.Name, ".") {
			continue
		}
		last := u.Since
		if u.Last.After(last) {
			last = u.Last
		}
		if r.facts.Now.Sub(last) < longEnough {
			continue
		}
		told[p.Name] = true
		f := found{of: p.Name, importance: low, title: "Policy " + p.Name + " is not used", path: r.where(p.Name), fix: "Turn it off", do: r.turnOff(p.Name)}
		if u.Last.IsZero() {
			f.text = "No connection matched it since " + day(u.Since) + "."
		} else {
			f.text = "The last connection matched it on " + day(u.Last) + "."
		}
		f.text += " Turn it off, unless it is for something rare. Delete it once nobody misses it."
		if r.outside(p.From) {
			f.importance = medium
			f.text += " It opens a way in from the internet."
		}
		r.policyFinding("unused", f)
	}
}

// wide finds policies for every service that only a few are used of.
func (r *reviewer) wide(list []*match, told map[string]bool) {
	for _, p := range list {
		ports := r.facts.Ports[p.Name]
		if told[p.Name] || len(ports) == 0 || p.Action != api.PolicyActionAllow || p.ports != nil || len(model.List(p.Apps)) > 0 || strings.Contains(p.Name, ".") {
			continue
		}
		var services []string
		for _, port := range ports {
			if s, ok := model.ServiceOfPort(r.c, port); ok {
				services = append(services, s)
			}
		}
		f := found{of: p.Name, importance: medium, title: "Policy " + p.Name + " allows more than is used", path: r.where(p.Name, "services"),
			text: "It allows every service, but only " + words(ports) + " was used since " + day(r.facts.PortsSince) + ". Name these in the policy, so nothing else gets through."}
		if len(services) == len(ports) {
			f.fix, f.do = "Allow only "+words(services), r.change(p.Name, func(p *api.Policy) { p.Services = &services })
		}
		r.policyFinding("wide", f)
	}
}

// lists of a policy where one entry more is the same as another policy.
var lists = []struct {
	name string
	of   func(p *api.Policy) **[]string
}{
	{"sources", func(p *api.Policy) **[]string { return &p.Sources }},
	{"destinations", func(p *api.Policy) **[]string { return &p.Destinations }},
	{"services", func(p *api.Policy) **[]string { return &p.Services }},
	{"apps", func(p *api.Policy) **[]string { return &p.Apps }},
	{"users", func(p *api.Policy) **[]string { return &p.Users }},
}

// joinable finds policies right after each other that differ in one list.
func (r *reviewer) joinable(list []*match, told map[string]bool) {
	for i, p := range list {
		if told[p.Name] || strings.Contains(p.Name, ".") || !p.plain() || !p.decides() {
			continue
		}
		j := slices.IndexFunc(list[i+1:], func(q *match) bool { return q.From == "" || q.to == "" || q.From == p.From && q.to == p.to })
		if j < 0 {
			continue
		}
		q := list[i+1+j]
		if told[q.Name] || strings.Contains(q.Name, ".") || !q.plain() || q.same != p.same {
			continue
		}
		a, b := fields(p.Policy), fields(q.Policy)
		var differ []string
		for _, k := range conditions {
			x, _ := json.Marshal(a[k])
			y, _ := json.Marshal(b[k])
			if string(x) != string(y) {
				differ = append(differ, k)
			}
		}
		if len(differ) != 1 || a[differ[0]] == nil || b[differ[0]] == nil {
			continue
		}
		k := slices.IndexFunc(lists, func(l struct {
			name string
			of   func(p *api.Policy) **[]string
		}) bool {
			return l.name == differ[0]
		})
		if k < 0 {
			continue
		}
		told[q.Name] = true
		field, first, second := lists[k].of, p.Name, q.Name
		r.policyFinding("joinable", found{of: q.Name, importance: low, title: "Policies " + first + " and " + second + " can be one", path: r.where(second),
			text: fmt.Sprintf("They only differ in their %s. One policy with both is shorter and does the same.", lists[k].name), fix: "Add it to " + first,
			do: func(c *model.Config) {
				x, y := policy(c, first), policy(c, second)
				if x == nil || y == nil {
					return
				}
				all := slices.Clone(model.List(*field(x)))
				for _, s := range model.List(*field(y)) {
					if !slices.Contains(all, s) {
						all = append(all, s)
					}
				}
				*field(x) = &all
				remove(second)(c)
			}})
	}
}

func (r *reviewer) turnedOff() {
	for _, p := range r.c.Policies {
		u, known := r.facts.Usage[p.Name]
		if model.Bool(p.Disabled) && known && r.facts.Now.Sub(u.Since) >= longEnough {
			r.policyFinding("turned-off", found{of: p.Name, importance: low, title: "Policy " + p.Name + " is turned off since " + day(u.Since), path: r.where(p.Name),
				text: "Nobody seems to miss it. It stays in the history of the configuration when you delete it.", fix: "Delete it", do: remove(p.Name)})
		}
	}
}

func (r *reviewer) unusedObjects() {
	unused := model.Unused(r.c, "addresses", "services", "ruleSets", "timeRanges", "serverPools", "reverseProxies")
	for _, x := range []struct {
		list, title string
		drop        func(c *model.Config, unused func(string) bool)
	}{
		{"addresses", "Address objects that nothing uses", func(c *model.Config, unused func(string) bool) {
			c.Addresses = slices.DeleteFunc(slices.Clone(c.Addresses), func(a api.Address) bool { return unused(a.Name) })
		}},
		{"services", "Services of your own that nothing uses", func(c *model.Config, unused func(string) bool) {
			c.Services = slices.DeleteFunc(slices.Clone(c.Services), func(a api.Service) bool { return unused(a.Name) })
		}},
		{"ruleSets", "Rule sets that nothing applies", func(c *model.Config, unused func(string) bool) {
			dropFrom(&c.RuleSets, func(a api.RuleSet) bool { return unused(a.Name) })
		}},
		{"timeRanges", "Time ranges that nothing uses", func(c *model.Config, unused func(string) bool) {
			dropFrom(&c.TimeRanges, func(a api.TimeRange) bool { return unused(a.Name) })
		}},
		{"serverPools", "Load balancers that nothing uses", func(c *model.Config, unused func(string) bool) {
			dropFrom(&c.ServerPools, func(a api.ServerPool) bool { return unused(a.Name) })
		}},
		{"reverseProxies", "Reverse proxies that no policy uses", func(c *model.Config, unused func(string) bool) {
			dropFrom(&c.ReverseProxies, func(a api.ReverseProxy) bool { return unused(a.Name) })
		}},
	} {
		names := unused[x.list]
		if x.list == "addresses" {
			// Others fill these objects, so they may be about to be used.
			names = slices.DeleteFunc(names, func(n string) bool {
				return slices.ContainsFunc(r.c.Addresses, func(a api.Address) bool {
					return a.Name == n && (a.Type == api.AddressTypeDynamic || a.Type == api.AddressTypeHoneypot)
				})
			})
		}
		if len(names) == 0 {
			continue
		}
		r.policyFinding("unused-objects", found{of: x.list, importance: low, title: x.title, text: some(names) + ". A short list is easier to read.", path: []string{x.list},
			fix: "Delete " + map[bool]string{true: "it", false: fmt.Sprintf("all %d", len(names))}[len(names) == 1],
			do: func(c *model.Config) {
				x.drop(c, func(n string) bool { return slices.Contains(names, n) })
			}})
	}
}

func dropFrom[T any](l **[]T, gone func(T) bool) {
	rest := slices.DeleteFunc(slices.Clone(model.List(*l)), gone)
	if *l = &rest; len(rest) == 0 {
		*l = nil
	}
}
