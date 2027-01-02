package dnsfilter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// These are the settings of Nexora as one document, see "DNS settings as one
// document" in its docs/operations.md. Only what the firewall uses is here.
type (
	document struct {
		Resolver      map[string]any  `json:"resolver,omitempty"`
		Resolution    map[string]any  `json:"resolution,omitempty"`
		Dnssec        map[string]any  `json:"dnssec,omitempty"`
		AccessControl map[string]any  `json:"access_control,omitempty"`
		SafeSearch    *safeSearch     `json:"safe_search,omitempty"`
		Allowlist     []string        `json:"allowlist"`
		Upstreams     []upstream      `json:"upstreams"`
		ForwardZones  []forwardZone   `json:"forward_zones"`
		Lists         []filterList    `json:"filter_lists"`
		Categories    []category      `json:"filter_categories"`
		Groups        []policyGroup   `json:"policy_groups"`
		Rewrites      []rewriteRecord `json:"rewrites"`
		// Nil if this version of Nexora does not have them.
		Keys     *[]object `json:"tsig_keys,omitempty"`
		Anchors  *[]object `json:"trust_anchors,omitempty"`
		Negative *[]object `json:"negative_trust_anchors,omitempty"`
		Rpz      *[]object `json:"rpz_zones,omitempty"`
		Catalogs *[]object `json:"catalog_zones,omitempty"`
		Zones    *[]object `json:"zones,omitempty"`
		Odoh     object    `json:"odoh,omitempty"`
	}
	upstream struct {
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
		Address  string `json:"address,omitempty"`
		TLSName  string `json:"tls_server_name,omitempty"`
		URL      string `json:"doh_url,omitempty"`
		CA       string `json:"ca_certificate_pem,omitempty"`
		Timeout  int    `json:"timeout_ms"`
		Position int    `json:"position"`
		Enabled  bool   `json:"enabled"`
	}
	forwardZone struct {
		Domain    string   `json:"domain"`
		Addresses []string `json:"addresses"`
		Validate  bool     `json:"validate"`
	}
	safeSearch struct {
		Google     bool   `json:"google"`
		Bing       bool   `json:"bing"`
		DuckDuckGo bool   `json:"duckduckgo"`
		YouTube    string `json:"youtube"`
	}
	filterList struct {
		Name    string `json:"name"`
		Kind    string `json:"kind"`
		URL     string `json:"url"`
		Refresh int    `json:"refresh_interval_seconds"`
		Enabled bool   `json:"enabled"`
	}
	category struct {
		Key  string `json:"key"`
		Mode string `json:"mode"`
		// Sources is the whole choice. Without it, the usual sources count.
		Sources []source `json:"sources,omitempty"`
	}
	source struct {
		Key     string `json:"key"`
		Enabled bool   `json:"enabled"`
	}
	policyGroup struct {
		Name        string      `json:"name"`
		Description string      `json:"description"`
		Cidrs       []string    `json:"cidrs"`
		Lists       []string    `json:"filter_lists"`
		Categories  []string    `json:"category_keys"`
		Allowlist   []string    `json:"allowlist"`
		SafeSearch  *safeSearch `json:"safe_search,omitempty"`
	}
	rewriteRecord struct {
		Group *string `json:"policy_group,omitempty"`
		Name  string  `json:"name"`
		Type  string  `json:"type"`
		Value string  `json:"value"`
		TTL   *int    `json:"ttl,omitempty"`
	}
)

var answers = map[api.DnsFilterAnswer]string{
	"": "null_ip", api.DnsFilterAnswerNoAddress: "null_ip", api.DnsFilterAnswerNoSuchName: "nxdomain", api.DnsFilterAnswerRefused: "refused",
}

const (
	usualRefresh = 24 * 60 // minutes
	usualTTL     = 300
)

const (
	ourUpstream = "firewall"
	ourAddress  = "127.0.0.1:53"
	usualWait   = 2000 // milliseconds
)

// usualUpstream is dnsmasq on this machine.
var usualUpstream = upstream{Name: ourUpstream, Protocol: "udp", Address: ourAddress, Timeout: 5000, Enabled: true}

// ours says whether the filter has settings that came from the firewall.
func (d document) ours() bool {
	return slices.ContainsFunc(d.Upstreams, func(u upstream) bool { return u.Name == ourUpstream }) ||
		slices.ContainsFunc(d.ForwardZones, func(z forwardZone) bool { return domain(z.Domain) == render.DnsFilterProbe })
}

// apart says whether the filter may ask others than dnsmasq. It then needs to
// know which names only the firewall can answer.
func apart(f api.DnsFilter) bool {
	return len(model.Items(f.Upstreams)) > 0 || len(model.Items(f.Options)) > 0
}

// ownDomains are the domains that only the firewall knows.
func ownDomains(c model.Config) []string {
	out := []string{render.DnsFilterProbe}
	add := func(d string) {
		if d = domain(strings.TrimPrefix(d, "*.")); d != "" && !slices.ContainsFunc(out, func(o string) bool { return within(d, o) }) {
			out = append(out, d)
		}
	}
	add(model.Str(c.Dns.Domain))
	for _, d := range model.List(c.Dns.Domains) {
		add(d.Name)
	}
	for _, h := range model.Items(c.Dns.Hosts) {
		add(h.Name)
	}
	// The names of inside addresses. Nobody outside can know them.
	for _, i := range c.Interfaces {
		for _, a := range model.List(i.Addresses) {
			p, err := netip.ParsePrefix(a)
			if err != nil || !p.Addr().IsPrivate() {
				continue
			}
			b := p.Addr().As16()
			switch {
			case p.Addr().Is6():
				add(fmt.Sprintf("%x.%x.ip6.arpa", b[0]&15, b[0]>>4))
			case b[12] == 10:
				add("10.in-addr.arpa")
			default:
				add(fmt.Sprintf("%d.%d.in-addr.arpa", b[13], b[12]))
			}
		}
	}
	return out
}

// sections sorts the options into their sections.
func (d *document) sections() map[string]*map[string]any {
	return map[string]*map[string]any{"resolver": &d.Resolver, "resolution": &d.Resolution, "dnssec": &d.Dnssec, "access_control": &d.AccessControl}
}

func same(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// optionText is the value of an option in the configuration.
func optionText(name string, v any) string {
	if _, ok := model.DnsOptions[name].([]string); ok {
		var l []string
		b, _ := json.Marshal(v)
		_ = json.Unmarshal(b, &l)
		if name == askersOption {
			l = slices.DeleteFunc(l, func(s string) bool { return slices.Contains(ourselves, s) })
		}
		return strings.Join(l, " ")
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}

const askersOption = "access_control.allow_cidrs"

// ourselves may always ask, or the firewall could not see whether the filter
// works.
var ourselves = []string{"127.0.0.0/8", "::1/128"}

func orEmpty(l *[]string) []string { return append([]string{}, model.List(l)...) }

func toSafeSearch(s *api.SafeSearch) *safeSearch {
	out := &safeSearch{YouTube: "off"}
	if s != nil {
		out.Google, out.Bing, out.DuckDuckGo = model.Bool(s.Google), model.Bool(s.Bing), model.Bool(s.Duckduckgo)
		if s.Youtube != nil && *s.Youtube != "" {
			out.YouTube = string(*s.Youtube)
		}
	}
	return out
}

func fromSafeSearch(s *safeSearch) *api.SafeSearch {
	if s == nil || !s.Google && !s.Bing && !s.DuckDuckGo && (s.YouTube == "off" || s.YouTube == "") {
		return nil
	}
	yes := func(b bool) *bool {
		if b {
			return &b
		}
		return nil
	}
	out := &api.SafeSearch{Google: yes(s.Google), Bing: yes(s.Bing), Duckduckgo: yes(s.DuckDuckGo)}
	if s.YouTube != "off" && s.YouTube != "" {
		out.Youtube = model.Ptr(api.SafeSearchYoutube(s.YouTube))
	}
	return out
}

// settings are what the filter has to do for f. Unless f names other servers,
// it asks dnsmasq on this machine, so names of devices, forwarders and
// encryption work the same with and without the filter. dnsmasq also refuses
// outside names that point at inside addresses. own are the domains that only
// dnsmasq knows.
func settings(f api.DnsFilter, own []string) document {
	answer := api.DnsFilterAnswer("")
	if f.Answer != nil {
		answer = *f.Answer
	}
	d := document{SafeSearch: toSafeSearch(f.SafeSearch), Allowlist: orEmpty(f.Allow), Upstreams: []upstream{}, ForwardZones: []forwardZone{},
		Lists: []filterList{}, Categories: []category{}, Groups: []policyGroup{}, Rewrites: []rewriteRecord{}}
	in := d.sections()
	for _, m := range in {
		*m = map[string]any{}
	}
	put := func(name string, v any) {
		section, key, _ := strings.Cut(name, ".")
		(*in[section])[key] = v
	}
	for name, v := range model.DnsOptions {
		put(name, v)
	}
	put("resolver.block_mode", answers[answer])
	for _, o := range model.Items(f.Options) {
		v, err := model.DnsOptionValue(o.Name, o.Value)
		if err != nil {
			continue // the configuration was checked
		}
		if o.Name == askersOption {
			v = append(v.([]string), ourselves...)
		}
		put(o.Name, v)
	}
	for i, x := range model.Items(f.Upstreams) {
		u := upstream{Name: x.Name, Protocol: string(x.Protocol), Address: model.Str(x.Address), TLSName: model.Str(x.TlsName), URL: model.Str(x.Url),
			CA: model.Str(x.Ca), Timeout: usualWait, Position: i, Enabled: !model.Bool(x.Disabled)}
		if x.Timeout != nil {
			u.Timeout = *x.Timeout
		}
		d.Upstreams = append(d.Upstreams, u)
	}
	if len(d.Upstreams) == 0 {
		d.Upstreams = append(d.Upstreams, usualUpstream)
	}
	for _, x := range model.Items(f.ForwardZones) {
		if model.Bool(x.Disabled) {
			continue
		}
		d.ForwardZones = append(d.ForwardZones, forwardZone{Domain: x.Domain, Addresses: x.Addresses, Validate: model.Bool(x.Validate)})
	}
	if apart(f) {
		for _, o := range own {
			if !slices.ContainsFunc(d.ForwardZones, func(z forwardZone) bool { return domain(z.Domain) == o }) {
				d.ForwardZones = append(d.ForwardZones, forwardZone{Domain: o, Addresses: []string{ourAddress}})
			}
		}
	}
	for _, x := range model.Items(f.Lists) {
		minutes := usualRefresh
		if x.RefreshMinutes != nil {
			minutes = *x.RefreshMinutes
		}
		d.Lists = append(d.Lists, filterList{Name: x.Name, Kind: string(x.Kind), URL: x.Url, Refresh: minutes * 60, Enabled: !model.Bool(x.Disabled)})
	}
	for _, x := range model.Items(f.Categories) {
		c := category{Key: x.Name, Mode: string(x.For)}
		for _, s := range model.List(x.Sources) {
			c.Sources = append(c.Sources, source{s, true})
		}
		d.Categories = append(d.Categories, c)
	}
	for _, x := range model.Items(f.Groups) {
		g := policyGroup{Name: x.Name, Description: model.Str(x.Description), Cidrs: []string{}, Lists: orEmpty(x.Lists), Categories: orEmpty(x.Categories),
			Allowlist: orEmpty(x.Allow), SafeSearch: toSafeSearch(x.SafeSearch)}
		for _, n := range model.List(x.Networks) {
			if p, ok := model.ParseNetwork(n); ok {
				g.Cidrs = append(g.Cidrs, p.String())
			}
		}
		d.Groups = append(d.Groups, g)
	}
	for _, x := range model.Items(f.Rewrites) {
		if model.Bool(x.Disabled) {
			continue
		}
		ttl := usualTTL
		if x.Ttl != nil {
			ttl = *x.Ttl
		}
		r := rewriteRecord{Name: x.Domain, Type: string(x.Type), Value: x.Value, TTL: &ttl}
		if model.Str(x.Group) != "" {
			r.Group = x.Group
		}
		d.Rewrites = append(d.Rewrites, r)
	}
	host(&d, model.Items(f.Hosted))
	return d
}

// index finds things by name, to keep their order and what only the firewall
// knows about them.
func index[T any](l *[]T, key func(T) string) map[string]int {
	out := map[string]int{}
	for i, x := range model.Items(l) {
		out[key(x)] = i
	}
	return out
}

func inOrder[T any](l []T, old map[string]int, key func(T) string) *[]T {
	if len(l) == 0 {
		return nil
	}
	place := func(x T) int {
		if i, ok := old[key(x)]; ok {
			return i
		}
		return len(old)
	}
	slices.SortStableFunc(l, func(a, b T) int { return place(a) - place(b) })
	return &l
}

// optional leaves out what is empty. Lists that only differ in their order or
// spelling stay as the user wrote them.
func optional(l []string, old *[]string, same func(string) string) *[]string {
	norm := func(l []string) []string {
		out := make([]string, len(l))
		for i, s := range l {
			out[i] = same(s)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	if slices.Equal(norm(l), norm(model.List(old))) {
		return old
	}
	if len(l) == 0 {
		return nil
	}
	return &l
}

func plain(s string) string { return s }

func domain(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func network(s string) string {
	if p, ok := model.ParseNetwork(s); ok {
		return p.String()
	}
	return s
}

func rewriteKey(group *string, name, typ, value string) string {
	return strings.Join([]string{model.Str(group), domain(name), typ, domain(value)}, " ")
}

// withoutLists returns f with domains in place of the names of domain lists, where
// the filter gives them back.
func withoutLists(c model.Config, f api.DnsFilter) api.DnsFilter {
	plain := func(l *[]string) *[]string {
		if l == nil {
			return nil
		}
		return model.Ptr(model.Domains(c, *l))
	}
	f.Allow = plain(f.Allow)
	if f.Groups != nil {
		f.Groups = model.Ptr(slices.Clone(*f.Groups))
		for i := range *f.Groups {
			(*f.Groups)[i].Allow = plain((*f.Groups)[i].Allow)
		}
	}
	return f
}

// keepLists leaves the names of domain lists in f whose domains are all still
// allowed. The filter only knows the domains.
func keepLists(c model.Config, f *api.DnsFilter, old api.DnsFilter) {
	keep := func(now, before *[]string) *[]string {
		if now == nil || before == nil {
			return now
		}
		return model.Ptr(model.KeepDomains(c, *before, *now))
	}
	f.Allow = keep(f.Allow, old.Allow)
	at := index(old.Groups, func(x api.DnsGroup) string { return x.Name })
	for i, g := range model.Items(f.Groups) {
		if n, ok := at[g.Name]; ok {
			(*f.Groups)[i].Allow = keep(g.Allow, (*old.Groups)[n].Allow)
		}
	}
}

// keepNames leaves address objects in groups whose networks are still theirs.
// The filter only knows the networks.
func keepNames(c model.Config, groups, old *[]api.DnsGroup) {
	at := index(old, func(x api.DnsGroup) string { return x.Name })
	for i, g := range model.Items(groups) {
		if n, ok := at[g.Name]; ok {
			if before := (*old)[n].Networks; model.SameNetworks(c, model.List(before), model.List(g.Networks)) {
				(*groups)[i].Networks = before
			}
		}
	}
}

// adoptResolution puts into f how d finds answers.
func adoptResolution(f api.DnsFilter, d document) api.DnsFilter {
	if mode, ok := d.Resolver["block_mode"].(string); ok {
		have := api.DnsFilterAnswer("")
		if f.Answer != nil {
			have = *f.Answer
		}
		for _, a := range []api.DnsFilterAnswer{api.DnsFilterAnswerNoAddress, api.DnsFilterAnswerNoSuchName, api.DnsFilterAnswerRefused} {
			if answers[a] == mode && answers[have] != mode {
				f.Answer = &a
			}
		}
	}

	old := map[string]string{}
	for _, o := range model.Items(f.Options) {
		old[o.Name] = o.Value
	}
	var options []api.DnsOption
	in := d.sections()
	for name, usual := range model.DnsOptions {
		section, key, _ := strings.Cut(name, ".")
		v, there := (*in[section])[key]
		if !there {
			if o, ok := old[name]; ok {
				options = append(options, api.DnsOption{Name: name, Value: o})
			}
			continue
		}
		t := optionText(name, v)
		if o, ok := old[name]; ok && sameOption(name, o, t) {
			t = o
		} else if sameOption(name, optionText(name, usual), t) {
			continue
		}
		options = append(options, api.DnsOption{Name: name, Value: t})
	}
	slices.SortFunc(options, func(a, b api.DnsOption) int { return strings.Compare(a.Name, b.Name) })
	at := index(f.Options, func(x api.DnsOption) string { return x.Name })
	f.Options = inOrder(options, at, func(x api.DnsOption) string { return x.Name })

	oldUpstreams := model.Items(f.Upstreams)
	at = index(f.Upstreams, func(x api.DnsUpstream) string { return x.Name })
	var upstreams []api.DnsUpstream
	for _, x := range d.Upstreams {
		u := api.DnsUpstream{Name: x.Name, Protocol: api.DnsUpstreamProtocol(x.Protocol), Address: some(x.Address), TlsName: some(x.TLSName), Url: some(x.URL), Ca: some(x.CA)}
		if i, ok := at[x.Name]; ok {
			u.Timeout = oldUpstreams[i].Timeout
			if model.Str(oldUpstreams[i].Ca) != "" && strings.TrimSpace(*oldUpstreams[i].Ca) == strings.TrimSpace(x.CA) {
				u.Ca = oldUpstreams[i].Ca
			}
		}
		if u.Timeout == nil && x.Timeout != usualWait || u.Timeout != nil && *u.Timeout != x.Timeout {
			u.Timeout = &x.Timeout
		}
		if !x.Enabled {
			u.Disabled = model.Ptr(true)
		}
		upstreams = append(upstreams, u)
	}
	f.Upstreams = &upstreams // in their order, which counts
	if len(d.Upstreams) == 0 || len(d.Upstreams) == 1 && same(d.Upstreams[0], usualUpstream) {
		f.Upstreams = nil
	}

	oldZones := model.Items(f.ForwardZones)
	at = index(f.ForwardZones, func(x api.DnsForwardZone) string { return domain(x.Domain) })
	var zones []api.DnsForwardZone
	for _, x := range d.ForwardZones {
		i, known := at[domain(x.Domain)]
		// The others are ours, and settings puts them in again.
		if domain(x.Domain) == render.DnsFilterProbe || !known && len(x.Addresses) == 1 && x.Addresses[0] == ourAddress && !x.Validate {
			continue
		}
		z := api.DnsForwardZone{Domain: domain(x.Domain), Addresses: x.Addresses}
		if known {
			z.Domain = oldZones[i].Domain
		}
		if x.Validate {
			z.Validate = model.Ptr(true)
		}
		zones = append(zones, z)
	}
	for _, x := range oldZones {
		if _, now := index(&zones, func(z api.DnsForwardZone) string { return domain(z.Domain) })[domain(x.Domain)]; model.Bool(x.Disabled) && !now {
			zones = append(zones, x) // the filter does not know it
		}
	}
	f.ForwardZones = inOrder(zones, at, func(x api.DnsForwardZone) string { return domain(x.Domain) })
	return f
}

func some(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// sameOption compares two texts of an option. The order of a list and how its
// domains are written do not matter.
func sameOption(name, a, b string) bool {
	if _, ok := model.DnsOptions[name].([]string); !ok {
		return a == b
	}
	norm := func(s string) []string {
		l := strings.Fields(s)
		for i := range l {
			l[i] = domain(network(l[i]))
		}
		slices.Sort(l)
		return slices.Compact(l)
	}
	return slices.Equal(norm(a), norm(b))
}

// adopt puts the settings of d into f. What the filter does not know, such as
// whether it is on, stays as it is in f.
func adopt(f api.DnsFilter, d document) api.DnsFilter {
	f.Allow = optional(d.Allowlist, f.Allow, domain)
	f.SafeSearch = fromSafeSearch(d.SafeSearch)
	f = adoptResolution(f, d)
	f.Hosted = adoptHosted(f.Hosted, d)

	oldLists := model.Items(f.Lists)
	at := index(f.Lists, func(x api.DnsList) string { return x.Name })
	var lists []api.DnsList
	for _, x := range d.Lists {
		l := api.DnsList{Name: x.Name, Kind: api.DnsListKind(x.Kind), Url: x.URL}
		// Nexora counts in seconds.
		minutes := min((x.Refresh+59)/60, 43200)
		if i, ok := at[x.Name]; ok {
			l.RefreshMinutes = oldLists[i].RefreshMinutes
		}
		if l.RefreshMinutes == nil && minutes != usualRefresh || l.RefreshMinutes != nil && *l.RefreshMinutes != minutes {
			l.RefreshMinutes = &minutes
		}
		if !x.Enabled {
			l.Disabled = model.Ptr(true)
		}
		lists = append(lists, l)
	}
	f.Lists = inOrder(lists, at, func(x api.DnsList) string { return x.Name })

	oldCategories := model.Items(f.Categories)
	at = index(f.Categories, func(x api.DnsCategory) string { return x.Name })
	var categories []api.DnsCategory
	for _, x := range d.Categories {
		if x.Mode == "off" {
			continue
		}
		c := api.DnsCategory{Name: x.Key, For: api.DnsCategoryFor(x.Mode)}
		var on []string
		for _, s := range x.Sources {
			if s.Enabled {
				on = append(on, s.Key)
			}
		}
		if i, ok := at[x.Key]; ok {
			c.Sources = oldCategories[i].Sources
		}
		c.Sources = optional(on, c.Sources, plain)
		categories = append(categories, c)
	}
	f.Categories = inOrder(categories, at, func(x api.DnsCategory) string { return x.Name })

	oldGroups := model.Items(f.Groups)
	at = index(f.Groups, func(x api.DnsGroup) string { return x.Name })
	var groups []api.DnsGroup
	for _, x := range d.Groups {
		var old api.DnsGroup
		if i, ok := at[x.Name]; ok {
			old = oldGroups[i]
		}
		g := api.DnsGroup{
			Name: x.Name, Networks: optional(x.Cidrs, old.Networks, network), Lists: optional(x.Lists, old.Lists, plain),
			// A category that is off counts for nobody.
			Categories: optional(slices.DeleteFunc(slices.Clone(x.Categories), func(k string) bool {
				return !slices.ContainsFunc(categories, func(c api.DnsCategory) bool { return c.Name == k })
			}), old.Categories, plain),
			Allow: optional(x.Allowlist, old.Allow, domain), SafeSearch: fromSafeSearch(x.SafeSearch),
		}
		if x.Description != "" {
			g.Description = &x.Description
		}
		groups = append(groups, g)
	}
	f.Groups = inOrder(groups, at, func(x api.DnsGroup) string { return x.Name })

	oldRewrites := model.Items(f.Rewrites)
	key := func(x api.DnsRewrite) string { return rewriteKey(x.Group, x.Domain, string(x.Type), x.Value) }
	at = index(f.Rewrites, key)
	names := map[string]bool{}
	for _, x := range oldRewrites {
		names[x.Name] = true
	}
	var rewrites []api.DnsRewrite
	for _, x := range d.Rewrites {
		ttl := usualTTL
		if x.TTL != nil {
			ttl = *x.TTL
		}
		if i, ok := at[rewriteKey(x.Group, x.Name, x.Type, x.Value)]; ok {
			r := oldRewrites[i]
			r.Disabled = nil
			if r.Ttl == nil && ttl != usualTTL || r.Ttl != nil && *r.Ttl != ttl {
				r.Ttl = &ttl
			}
			rewrites = append(rewrites, r)
			continue
		}
		r := api.DnsRewrite{Name: x.Name, Domain: x.Name, Type: api.DnsRewriteType(x.Type), Value: x.Value, Group: x.Group}
		for n := 2; names[r.Name]; n++ {
			r.Name = fmt.Sprintf("%s-%d", x.Name, n)
		}
		names[r.Name] = true
		if ttl != usualTTL {
			r.Ttl = &ttl
		}
		rewrites = append(rewrites, r)
	}
	for _, x := range oldRewrites {
		if _, now := index(&rewrites, key)[key(x)]; model.Bool(x.Disabled) && !now {
			rewrites = append(rewrites, x) // the filter does not know it
		}
	}
	f.Rewrites = inOrder(rewrites, at, key)
	return f
}
