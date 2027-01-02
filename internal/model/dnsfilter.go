package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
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

// DnsOptions are the settings of Nexora that the firewall has no name of its
// own for, with what the firewall uses. Names are those of the document of its
// API, after the name of their section.
var DnsOptions = map[string]any{
	"resolver.strategy": "ordered", "resolver.parallel_max": 0, "resolver.cache_max_bytes": 32 << 20, "resolver.cache_min_ttl": 0,
	"resolver.cache_max_ttl": 86400, "resolver.cache_negative_max_ttl": 3600, "resolver.cache_stale_window": 3600, "resolver.block_ttl": 60,
	// dnsmasq refuses outside names that point at inside addresses.
	"resolver.rebind_protection": false, "resolver.rebind_allow_domains": []string{},
	"resolver.otlp_endpoint": "", "resolver.trace_sample_one_in": 0, "resolver.trace_slow_threshold_us": 100000,

	"resolution.mode": "forward", "resolution.qname_minimisation": true, "resolution.aggressive_nsec": false, "resolution.max_upstream_queries": 100,
	"resolution.max_delegation_depth": 32, "resolution.authority_port": 53, "resolution.recursor_cache_max_bytes": 64 << 20,
	"resolution.root_hints": json.RawMessage("[]"),

	// Names of inside devices are not signed.
	"dnssec.validation": false, "dnssec.validate_forwarded": false, "dnssec.rfc5011": false,

	// The rules of the firewall decide who may ask.
	"access_control.allow_cidrs": []string{"0.0.0.0/0", "::/0"}, "access_control.authoritative_allow_cidrs": []string{"0.0.0.0/0", "::/0"},
}

// DnsOptionValue reads the value of an option as Nexora wants it.
func DnsOptionValue(name, value string) (any, error) {
	usual, ok := DnsOptions[name]
	if !ok {
		return nil, fmt.Errorf("%q is not a setting of Nexora", name)
	}
	switch usual.(type) {
	case bool:
		if value != "true" && value != "false" {
			return nil, errors.New("Choose true or false")
		}
		return value == "true", nil
	case int:
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			return nil, errors.New("Enter a whole number")
		}
		return n, nil
	case []string:
		l := append([]string{}, strings.Fields(value)...)
		if name == "access_control.allow_cidrs" && len(l) == 0 {
			return nil, errors.New("Enter the networks that may ask")
		}
		if strings.HasPrefix(name, "access_control.") {
			for _, s := range l {
				if _, ok := ParseNetwork(s); !ok {
					return nil, fmt.Errorf("%q is not an address or a network", s)
				}
			}
		}
		return l, nil
	case json.RawMessage:
		if !json.Valid([]byte(value)) {
			return nil, errors.New("Enter JSON")
		}
		return json.RawMessage(value), nil
	}
	return value, nil
}

// DnsHostedKinds are what Nexora hosts, by the first part of the name in the
// configuration, with how many parts the name has.
var DnsHostedKinds = map[string]int{"zone": 2, "view": 3, "catalog": 2, "rpz": 2, "key": 2, "trust-anchor": 3, "no-validation": 2, "odoh": 1}

func (v *checker) dnsHosted(f *api.DnsFilter, p func(...string) []string) {
	seen := map[string]bool{}
	for _, h := range Items(f.Hosted) {
		name := strings.ToLower(h.Name)
		if seen[name] {
			v.add(p("hosted", h.Name), "%q is used twice", h.Name)
		}
		seen[name] = true
	}
	for _, h := range Items(f.Hosted) {
		parts := strings.Split(h.Name, "/")
		if DnsHostedKinds[parts[0]] != len(parts) || slices.Contains(parts, "") {
			v.add(p("hosted", h.Name), "%q does not say what it is. Use a name such as zone/example.com", h.Name)
			continue
		}
		if len(parts) > 1 && parts[0] != "trust-anchor" && !HostName(strings.ReplaceAll(parts[1], "_", "x")) {
			v.add(p("hosted", h.Name), "%q is not a domain name", parts[1])
		}
		if parts[0] == "view" && !seen[strings.ToLower("zone/"+parts[1])] {
			v.add(p("hosted", h.Name), "There is no zone %q", parts[1])
		}
		var settings map[string]json.RawMessage
		if s := Str(h.Settings); s != "" && json.Unmarshal([]byte(s), &settings) != nil {
			v.add(p("hosted", h.Name, "settings"), "Enter JSON, such as {\"kind\": \"primary\"}")
		}
		if strings.ContainsFunc(Str(h.File), func(r rune) bool { return unicode.IsControl(r) && !strings.ContainsRune("\t\r\n", r) }) {
			v.add(p("hosted", h.Name, "file"), "The file has characters that do not belong in a zone file")
		}
		for _, r := range List(h.Records) {
			if strings.HasPrefix(r, "$") || strings.ContainsAny(r, "\r\n") || len(strings.Fields(r)) < 4 {
				v.add(p("hosted", h.Name, "records"), "%q is not a record, such as www.example.com. 300 A 192.0.2.1", r)
			}
		}
	}
}

func (v *checker) dnsResolution(f *api.DnsFilter, p func(...string) []string) {
	seen := map[string]bool{}
	once := func(section, name string) {
		if seen[section+" "+name] {
			v.add(p(section, name), "%q is used twice", name)
		}
		seen[section+" "+name] = true
	}
	server := func(s string) bool {
		a, err := netip.ParseAddrPort(s)
		return err == nil && a.Port() != 0
	}
	const example = "%q is not an address with a port, such as 9.9.9.9:53"
	for _, u := range Items(f.Upstreams) {
		once("upstreams", u.Name)
		if u.Name == "" || len(u.Name) > 64 || u.Name != strings.TrimSpace(u.Name) || strings.ContainsFunc(u.Name, unicode.IsControl) {
			v.add(p("upstreams", u.Name), "%q cannot be the name of a server. Use up to 64 characters", u.Name)
		}
		switch u.Protocol {
		case api.DnsUpstreamProtocolUdp, api.DnsUpstreamProtocolTcp, api.DnsUpstreamProtocolDot:
			if !server(Str(u.Address)) {
				v.add(p("upstreams", u.Name, "address"), example, Str(u.Address))
			}
			if u.Protocol == api.DnsUpstreamProtocolDot && !HostName(Str(u.TlsName)) {
				v.add(p("upstreams", u.Name, "tlsName"), "Enter the name in the certificate of this server")
			}
		case api.DnsUpstreamProtocolDoh:
			if a, err := url.Parse(Str(u.Url)); err != nil || a.Scheme != "https" || a.Host == "" {
				v.add(p("upstreams", u.Name, "url"), "Enter an https address")
			}
		default:
			v.add(p("upstreams", u.Name, "protocol"), "Choose udp, tcp, dot or doh")
		}
		if u.Timeout != nil && (*u.Timeout < 50 || *u.Timeout > 5000) {
			v.add(p("upstreams", u.Name, "timeout"), "Wait between 50 and 5000 milliseconds")
		}
	}
	for _, z := range Items(f.ForwardZones) {
		once("forwardZones", strings.ToLower(strings.TrimSuffix(z.Domain, ".")))
		if !HostName(z.Domain) {
			v.add(p("forwardZones", z.Domain), "%q is not a domain name", z.Domain)
		}
		if len(z.Addresses) == 0 || len(z.Addresses) > 16 {
			v.add(p("forwardZones", z.Domain, "addresses"), "Enter 1 to 16 servers")
		}
		for _, a := range z.Addresses {
			if !server(a) {
				v.add(p("forwardZones", z.Domain, "addresses"), example, a)
			}
		}
	}
	for _, o := range Items(f.Options) {
		once("options", o.Name)
		if _, err := DnsOptionValue(o.Name, o.Value); err != nil {
			v.add(p("options", o.Name), "%s", err)
		}
	}
}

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

	v.dnsResolution(f, p)
	v.dnsHosted(f, p)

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
