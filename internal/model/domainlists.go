package model

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const maxDomainLists, maxDomains, maxTogether = 200, 5000, 20000

// domainField is a setting with domains, and names of domain lists between them.
type domainField struct {
	path []string
	list **[]string
}

// domainFields returns the settings of c that take domain lists. They point into
// c, so c must not share them with a configuration that has to stay as it is.
func domainFields(c *Config) []domainField {
	var out []domainField
	add := func(l **[]string, path ...string) {
		if len(List(*l)) > 0 {
			out = append(out, domainField{path, l})
		}
	}
	if p := c.Proxy; p != nil {
		add(&p.BlockSites, "proxy", "blockSites")
	}
	if c.WebFilters != nil {
		for i := range *c.WebFilters {
			f := &(*c.WebFilters)[i]
			add(&f.Block, "webFilters", f.Name, "block")
			add(&f.Allow, "webFilters", f.Name, "allow")
		}
	}
	if f := c.DnsFilter; f != nil {
		add(&f.Allow, "dnsFilter", "allow")
		if f.Suspicious != nil {
			add(&f.Suspicious.Ignore, "dnsFilter", "suspicious", "ignore")
		}
		if f.Groups != nil {
			for i := range *f.Groups {
				g := &(*f.Groups)[i]
				add(&g.Allow, "dnsFilter", "groups", g.Name, "allow")
			}
		}
	}
	if d := c.Decryption; d != nil {
		add(&d.ExceptHosts, "decryption", "exceptHosts")
	}
	if a := c.Antivirus; a != nil {
		add(&a.ExceptHosts, "antivirus", "exceptHosts")
	}
	return out
}

func domainListsOf(c Config) map[string]api.DomainList {
	return byName(List(c.DomainLists), func(l api.DomainList) string { return l.Name })
}

// Domains returns what entered stands for: the domains themselves, and those of the
// domain lists that it names. Another name without a dot is a domain too, such as lan.
func Domains(c Config, entered []string) []string {
	return domainsIn(domainListsOf(c), entered)
}

func domainsIn(all map[string]api.DomainList, entered []string) []string {
	out, lists, have := []string{}, map[string]bool{}, map[string]bool{}
	var add func(names []string)
	put := func(d string) {
		if !have[d] {
			have[d] = true
			out = append(out, d)
		}
	}
	open := func(l api.DomainList) {
		if !lists[l.Name] {
			lists[l.Name] = true
			for _, d := range List(l.Domains) {
				put(d)
			}
			add(List(l.Members))
		}
	}
	add = func(names []string) {
		for _, n := range names {
			if l, ok := all[n]; ok {
				open(l)
			}
		}
	}
	for _, e := range entered {
		if l, ok := all[e]; ok {
			open(l)
		} else {
			put(e)
		}
	}
	return out
}

// KeepDomains returns how domains are written in a setting that had entered. A
// program that only knows the domains gave them back, so the lists that are still
// whole stay, and only what they do not have is typed.
func KeepDomains(c Config, entered, domains []string) []string {
	norm := func(d string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), ".")) }
	left, all := map[string]bool{}, domainListsOf(c)
	for _, d := range domains {
		left[norm(d)] = true
	}
	var out []string
	covered := map[string]bool{}
	for _, e := range entered {
		of := domainsIn(all, []string{e})
		if _, ok := all[e]; ok && !slices.ContainsFunc(of, func(d string) bool { return !left[norm(d)] }) {
			out = append(out, e)
			for _, d := range of {
				covered[norm(d)] = true
			}
		}
	}
	for _, d := range domains {
		if !covered[norm(d)] {
			out = append(out, d)
		}
	}
	return out
}

// withDomains returns c with domains in place of the names of domain lists, and
// ports in place of the services where the scanners look for connections.
func withDomains(c Config) Config {
	all := domainListsOf(c)
	named := len(all) > 0 && slices.ContainsFunc(domainFields(&c), func(f domainField) bool {
		return slices.ContainsFunc(List(*f.list), func(s string) bool { _, ok := all[s]; return ok })
	})
	if named {
		// What c points at belongs to others.
		if c.Proxy != nil {
			c.Proxy = Ptr(*c.Proxy)
		}
		if c.WebFilters != nil {
			c.WebFilters = Ptr(slices.Clone(*c.WebFilters))
		}
		if c.DnsFilter != nil {
			c.DnsFilter = Ptr(*c.DnsFilter)
			if s := c.DnsFilter.Suspicious; s != nil {
				c.DnsFilter.Suspicious = Ptr(*s)
			}
			if g := c.DnsFilter.Groups; g != nil {
				c.DnsFilter.Groups = Ptr(slices.Clone(*g))
			}
		}
		if c.Decryption != nil {
			c.Decryption = Ptr(*c.Decryption)
		}
		if c.Antivirus != nil {
			c.Antivirus = Ptr(*c.Antivirus)
		}
		for _, f := range domainFields(&c) {
			*f.list = Ptr(domainsIn(all, **f.list))
		}
	}
	if d := c.Decryption; d != nil {
		if l, ok := scanPorts(c, List(d.Ports)); ok {
			d = Ptr(*d)
			d.Ports, c.Decryption = &l, d
		}
	}
	if a := c.Antivirus; a != nil {
		if l, ok := scanPorts(c, List(a.Ports)); ok {
			a = Ptr(*a)
			a.Ports, c.Antivirus = &l, a
		}
	}
	return c
}

// scanPorts puts the TCP ports of services in place of their names, and reports
// whether entered names any. What is wrong stays, and the checks report it.
func scanPorts(c Config, entered []string) ([]string, bool) {
	var out []string
	var ranges [][2]int
	found := false
	for _, e := range entered {
		if !nameRE.MatchString(e) {
			if from, to, err := PortRange(e); err == nil {
				ranges = append(ranges, [2]int{from, to})
			} else {
				out = append(out, e)
			}
			continue
		}
		ports, err := tcpPorts(c, e)
		if err != nil {
			out = append(out, e)
			continue
		}
		found = true
		ranges = append(ranges, ports...)
	}
	if !found {
		return nil, false
	}
	// Two services can have the same port, which is no mistake.
	slices.SortFunc(ranges, func(a, b [2]int) int { return cmp.Compare(a[0], b[0]) })
	var merged [][2]int
	for _, r := range ranges {
		if n := len(merged); n > 0 && r[0] <= merged[n-1][1]+1 {
			merged[n-1][1] = max(merged[n-1][1], r[1])
		} else {
			merged = append(merged, r)
		}
	}
	for _, r := range merged {
		if s := strconv.Itoa(r[0]); r[0] == r[1] {
			out = append(out, s)
		} else {
			out = append(out, fmt.Sprintf("%s-%d", s, r[1]))
		}
	}
	return out, true
}

// tcpPorts returns the TCP ports of a service object, also of one that is a group.
func tcpPorts(c Config, name string) ([][2]int, error) {
	all := byName(withServices(c).Services, func(s api.Service) string { return s.Name })
	if _, ok := all[name]; !ok {
		return nil, fmt.Errorf("%q is not a port, a port range or a service object", name)
	}
	var out [][2]int
	seen := map[string]bool{}
	var add func(name string)
	add = func(name string) {
		s, ok := all[name]
		if !ok || seen[name] {
			return
		}
		seen[name] = true
		if s.Protocol == api.ServiceProtocolTcp {
			for _, p := range List(s.Ports) {
				if from, to, err := PortRange(p); err == nil {
					out = append(out, [2]int{from, to})
				}
			}
		}
		for _, m := range List(s.Members) {
			add(m)
		}
	}
	if add(name); len(out) == 0 {
		return nil, fmt.Errorf("%s has no TCP ports", name)
	}
	return out, nil
}

// domainLists checks the lists themselves. What a setting has besides their names is
// checked with that setting.
func (v *checker) domainLists() {
	own := List(v.c.DomainLists)
	all := keys(v, "domainLists", own, func(l api.DomainList) string { return l.Name }, nameRE, nameRule)
	if len(own) > maxDomainLists {
		v.add(at("domainLists"), "Use at most %d domain lists", maxDomainLists)
	}
	for _, l := range own {
		where := func(f string) []string { return at("domainLists", l.Name, f) }
		domains := List(l.Domains)
		if len(domains)+len(List(l.Members)) == 0 {
			v.add(where("domains"), "Add at least one domain, such as example.com, or other domain lists")
		}
		if len(domains) > maxDomains {
			v.add(where("domains"), "Use at most %d domains", maxDomains)
		}
		seen := map[string]bool{}
		for _, d := range domains {
			if !HostName(d) || !domainRE.MatchString(d) {
				v.add(where("domains"), "%q is not a domain. Enter one such as example.com, which includes every name below it", d)
			} else if seen[strings.ToLower(d)] {
				v.add(where("domains"), "%q is listed twice", d)
			}
			seen[strings.ToLower(d)] = true
		}
		refs(v, all, "domain list", List(l.Members), where("members"))
		if leadsBack(all, l.Name) {
			v.add(where("members"), "%s cannot belong to itself", l.Name)
		}
	}
	raw := v.raw
	for _, f := range domainFields(&raw) {
		for i, e := range List(*f.list) {
			if _, ok := all[e]; ok && slices.Contains((**f.list)[:i], e) {
				v.add(f.path, "%q is listed twice", e)
			}
		}
	}
	for _, f := range domainFields(&v.c) {
		if len(**f.list) > maxTogether {
			v.add(f.path, "These lists have %d domains together. Use at most %d", len(**f.list), maxTogether)
		}
	}
}

// leadsBack reports whether a domain list is a member of itself.
func leadsBack(all map[string]api.DomainList, name string) bool {
	seen := map[string]bool{}
	var in func(names []string) bool
	in = func(names []string) bool {
		return slices.ContainsFunc(names, func(n string) bool {
			if n == name {
				return true
			}
			if seen[n] {
				return false
			}
			seen[n] = true
			return in(List(all[n].Members))
		})
	}
	return in(List(all[name].Members))
}

// LeftDomains finds settings of c that name a domain list which old has and c has
// not. The name would count as a domain, so nobody would notice that the list is gone.
func LeftDomains(old, c Config) []api.Problem {
	was, is := domainListsOf(old), domainListsOf(c)
	var out []api.Problem
	for _, f := range domainFields(&c) {
		for _, e := range **f.list {
			if _, ok := was[e]; !ok {
				continue
			}
			if _, ok := is[e]; !ok {
				out = append(out, api.Problem{Path: f.path, Message: fmt.Sprintf("There is no domain list named %q anymore. Remove it here too", e)})
			}
		}
	}
	return out
}
