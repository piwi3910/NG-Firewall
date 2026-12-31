package dnsfilter

import (
	"fmt"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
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
		ForwardZones  []struct{}      `json:"forward_zones"`
		Lists         []filterList    `json:"filter_lists"`
		Categories    []category      `json:"filter_categories"`
		Groups        []policyGroup   `json:"policy_groups"`
		Rewrites      []rewriteRecord `json:"rewrites"`
	}
	upstream struct {
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
		Address  string `json:"address"`
		Timeout  int    `json:"timeout_ms"`
		Position int    `json:"position"`
		Enabled  bool   `json:"enabled"`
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

const ourUpstream = "firewall"

// ours says whether the filter has settings that came from the firewall.
func (d document) ours() bool {
	return slices.ContainsFunc(d.Upstreams, func(u upstream) bool { return u.Name == ourUpstream })
}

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

// settings are what the filter has to do for f. It asks dnsmasq on this
// machine, so names of devices, forwarders and encryption work the same with
// and without the filter. dnsmasq also refuses outside names that point at
// inside addresses.
func settings(f api.DnsFilter) document {
	answer := api.DnsFilterAnswer("")
	if f.Answer != nil {
		answer = *f.Answer
	}
	d := document{
		Resolver: map[string]any{
			"strategy": "ordered", "parallel_max": 0, "cache_max_bytes": 32 << 20, "cache_min_ttl": 0, "cache_max_ttl": 86400,
			"cache_negative_max_ttl": 3600, "cache_stale_window": 3600, "block_mode": answers[answer], "block_ttl": 60,
			"rebind_protection": false, "rebind_allow_domains": []string{},
			"otlp_endpoint": "", "trace_sample_one_in": 0, "trace_slow_threshold_us": 100000,
		},
		Resolution: map[string]any{
			"mode": "forward", "qname_minimisation": true, "aggressive_nsec": false, "max_upstream_queries": 100,
			"max_delegation_depth": 32, "authority_port": 53, "recursor_cache_max_bytes": 64 << 20, "root_hints": []string{},
		},
		// Names of inside devices are not signed.
		Dnssec: map[string]any{"validation": false, "validate_forwarded": false, "rfc5011": false},
		// The rules of the firewall decide who may ask.
		AccessControl: map[string]any{"allow_cidrs": []string{"0.0.0.0/0", "::/0"}, "authoritative_allow_cidrs": []string{}},
		SafeSearch:    toSafeSearch(f.SafeSearch),
		Allowlist:     orEmpty(f.Allow),
		Upstreams:     []upstream{{Name: ourUpstream, Protocol: "udp", Address: "127.0.0.1:53", Timeout: 5000, Enabled: true}},
		ForwardZones:  []struct{}{}, Lists: []filterList{}, Categories: []category{}, Groups: []policyGroup{}, Rewrites: []rewriteRecord{},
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

// adopt puts the settings of d into f. What the filter does not know, such as
// whether it is on, stays as it is in f.
func adopt(f api.DnsFilter, d document) api.DnsFilter {
	f.Allow = optional(d.Allowlist, f.Allow, domain)
	f.SafeSearch = fromSafeSearch(d.SafeSearch)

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
	f.Rewrites = inOrder(rewrites, at, key)
	return f
}
