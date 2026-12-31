package model

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// DnsCategories are the kinds of sites that the filter knows.
var DnsCategories = []string{"malware", "phishing", "ads-tracking", "adult", "gambling", "social", "crypto-mining", "piracy", "drugs", "fake-news", "dating", "games"}

// termsApply names the lists that are not free for commercial use, by category.
// All of them are among the usual lists of their category.
var termsApply = map[string]string{"malware": "urlhaus", "ads-tracking": "oisd-big", "adult": "oisd-nsfw"}

var (
	dnsGroupRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}$`)
	dnsSourceRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

// DnsFiltering reports whether names are to be filtered.
func DnsFiltering(c Config) bool { return c.DnsFilter != nil && Bool(c.DnsFilter.Enabled) }

// ParseNetwork reads an address or a network without host bits.
func ParseNetwork(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" && !a.Is4In6() {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	return p, err == nil && p == p.Masked() && !p.Addr().Is4In6()
}

func (v *checker) dnsFilter() {
	f := v.c.DnsFilter
	if f == nil {
		return
	}
	p := func(more ...string) []string { return append(at("dnsFilter"), more...) }
	domains := func(l *[]string, path []string) {
		for _, d := range List(l) {
			if !HostName(d) {
				v.add(path, "%q is not a domain name", d)
			}
		}
	}
	safe := func(s *api.SafeSearch, path []string) {
		if s != nil && s.Youtube != nil && *s.Youtube != "" && !s.Youtube.Valid() {
			v.add(join(path, "youtube"), "Choose moderate or strict, or leave it empty")
		}
	}
	unique := func(section, name string, seen map[string]bool) {
		if seen[name] {
			v.add(p(section, name), "%q is used twice", name)
		}
		seen[name] = true
	}
	if f.Answer != nil && *f.Answer != "" && !f.Answer.Valid() {
		v.add(p("answer"), "Choose no-address, no-such-name or refused")
	}
	domains(f.Allow, p("allow"))
	safe(f.SafeSearch, p("safeSearch"))

	seen := map[string]bool{}
	for _, x := range Items(f.Categories) {
		unique("categories", x.Name, seen)
		if !slices.Contains(DnsCategories, x.Name) {
			v.add(p("categories", x.Name), "%q is not a category. Choose from %s", x.Name, strings.Join(DnsCategories, ", "))
		}
		if !x.For.Valid() {
			v.add(p("categories", x.Name, "for"), "Choose everyone or groups")
		}
		for _, s := range List(x.Sources) {
			if !dnsSourceRE.MatchString(s) {
				v.add(p("categories", x.Name, "sources"), "%q is not the name of a list", s)
			}
		}
		if s, ok := termsApply[x.Name]; ok && !Bool(f.AcceptTerms) && (len(List(x.Sources)) == 0 || slices.Contains(*x.Sources, s)) {
			v.add(p("categories", x.Name), "The list %s in this category is only free for non-commercial use. Accept the terms, or choose the sources without it", s)
		}
	}

	lists := map[string]bool{}
	for _, x := range Items(f.Lists) {
		unique("lists", x.Name, lists)
		if x.Name == "" || len(x.Name) > 64 || x.Name != strings.TrimSpace(x.Name) || strings.HasPrefix(x.Name, "catalog:") || strings.ContainsFunc(x.Name, unicode.IsControl) {
			v.add(p("lists", x.Name), "%q cannot be the name of a list. Use up to 64 characters", x.Name)
		}
		if !x.Kind.Valid() {
			v.add(p("lists", x.Name, "kind"), "Choose block or allow")
		}
		if !updateAddress(x.Url) {
			v.add(p("lists", x.Name, "url"), "Enter an http or https address")
		}
		if m := x.RefreshMinutes; m != nil && (*m < 5 || *m > 43200) {
			v.add(p("lists", x.Name, "refreshMinutes"), "Download a list between every 5 and every 43200 minutes")
		}
	}

	if s := f.Suspicious; s != nil {
		if s.Action != nil && !s.Action.Valid() && *s.Action != "" {
			v.add(p("suspicious", "action"), "Choose alert, block or off")
		}
		if s.Hours != nil && (*s.Hours < 1 || *s.Hours > 720) {
			v.add(p("suspicious", "hours"), "Stop a domain for 1 to 720 hours")
		}
		domains(s.Ignore, p("suspicious", "ignore"))
	}

	groups, networks := map[string]bool{}, map[netip.Prefix]string{}
	for _, x := range Items(f.Groups) {
		unique("groups", x.Name, groups)
		if !dnsGroupRE.MatchString(x.Name) {
			v.add(p("groups", x.Name), "%q cannot be the name of a group. Use up to 63 letters, digits, spaces, dots, dashes and underscores", x.Name)
		}
		if len(Str(x.Description)) > 500 {
			v.add(p("groups", x.Name, "description"), "The description is too long")
		}
		if len(List(x.Networks)) == 0 {
			v.add(p("groups", x.Name, "networks"), "Add the address or network of a device")
		}
		for _, n := range List(x.Networks) {
			net, ok := ParseNetwork(n)
			if !ok {
				v.add(p("groups", x.Name, "networks"), "%q is not an address or a network", n)
			} else if other, dup := networks[net]; dup {
				v.add(p("groups", x.Name, "networks"), "%s is already in the group %s", n, other)
			} else {
				networks[net] = x.Name
			}
		}
		for _, k := range List(x.Categories) {
			i := slices.IndexFunc(Items(f.Categories), func(c api.DnsCategory) bool { return c.Name == k })
			if i < 0 {
				v.add(p("groups", x.Name, "categories"), "The category %q is off. Add it to the categories first, for everyone or for groups", k)
			}
		}
		for _, l := range List(x.Lists) {
			if !lists[l] {
				v.add(p("groups", x.Name, "lists"), "There is no list named %q", l)
			}
		}
		domains(x.Allow, p("groups", x.Name, "allow"))
		safe(x.SafeSearch, p("groups", x.Name, "safeSearch"))
	}

	seen = map[string]bool{}
	same := map[string]string{}
	for _, x := range Items(f.Rewrites) {
		unique("rewrites", x.Name, seen)
		if x.Name == "" || len(x.Name) > 280 || strings.ContainsFunc(x.Name, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
			v.add(p("rewrites", x.Name), "Give each entry a name without spaces")
		}
		if !HostName(strings.TrimPrefix(x.Domain, "*.")) {
			v.add(p("rewrites", x.Name, "domain"), "%q is not a name, such as nas.example.com or *.example.com", x.Domain)
		}
		a, err := netip.ParseAddr(x.Value)
		switch x.Type {
		case api.DnsRewriteTypeA:
			if err != nil || !a.Is4() {
				v.add(p("rewrites", x.Name, "value"), "%q is not an IPv4 address", x.Value)
			}
		case api.DnsRewriteTypeAAAA:
			if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
				v.add(p("rewrites", x.Name, "value"), "%q is not an IPv6 address", x.Value)
			}
		case api.DnsRewriteTypeCNAME:
			if err == nil || !HostName(x.Value) || strings.EqualFold(x.Value, x.Domain) {
				v.add(p("rewrites", x.Name, "value"), "%q is not another name", x.Value)
			}
		default:
			v.add(p("rewrites", x.Name, "type"), "Choose A, AAAA or CNAME")
		}
		if x.Ttl != nil && (*x.Ttl < 0 || *x.Ttl > 86400) {
			v.add(p("rewrites", x.Name, "ttl"), "Use 0 to 86400 seconds")
		}
		if g := Str(x.Group); g != "" && !groups[g] {
			v.add(p("rewrites", x.Name, "group"), "There is no group named %q", g)
		}
		k := strings.ToLower(strings.Join([]string{Str(x.Group), x.Domain, string(x.Type), x.Value}, " "))
		if other, dup := same[k]; dup {
			v.add(p("rewrites", x.Name), "%s already says the same", other)
		}
		same[k] = x.Name
	}
}
