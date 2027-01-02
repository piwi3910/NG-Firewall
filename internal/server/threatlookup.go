package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/feeds"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/threatlog"
)

const (
	lookupHits = 20
	// A large network can have thousands of entries in a list.
	lookupEntries = 20
)

var hashRE = regexp.MustCompile(`^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$`)

// wanted is what somebody searches for.
type wanted struct {
	kind  api.ThreatLookupKind
	value string
	where ipset.Range // of an address or network
}

// sought reads an address, network, domain, URL or fingerprint.
func sought(text string) (wanted, error) {
	v := strings.ToLower(strings.TrimSpace(text))
	// People who share indicators write them so that nobody clicks on them.
	v = strings.NewReplacer("[.]", ".", "(.)", ".", "[:]", ":", "hxxp", "http").Replace(v)
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" {
			return wanted{}, fail(http.StatusUnprocessableEntity, "%q is not a URL", text)
		}
		v = u.Hostname()
	} else if host, _, path := strings.Cut(v, "/"); path && model.HostName(host) && strings.Contains(host, ".") {
		if _, err := ipset.Parse(v); err != nil {
			v = host
		}
	}
	if r, err := ipset.Parse(v); err == nil {
		if r.From == r.To {
			return wanted{api.ThreatLookupKindAddress, r.From.String(), r}, nil
		}
		return wanted{api.ThreatLookupKindNetwork, r.String(), r}, nil
	}
	if h := strings.ReplaceAll(v, ":", ""); hashRE.MatchString(h) {
		return wanted{kind: api.ThreatLookupKindHash, value: h}, nil
	}
	v = strings.TrimSuffix(strings.TrimPrefix(v, "*."), ".")
	if !strings.Contains(v, ".") || !model.HostName(v) {
		return wanted{}, fail(http.StatusUnprocessableEntity, "%q is not an address, network, domain, URL or fingerprint", text)
	}
	return wanted{kind: api.ThreatLookupKindDomain, value: v}, nil
}

// inForce tells which list of threat blocking an object is part of, if any.
func inForce(c model.Config) map[string]string {
	members := map[string][]string{}
	for _, a := range c.Addresses {
		members[a.Name] = model.List(a.Members)
	}
	out := map[string]string{}
	block, _ := model.Threats(c)
	for _, l := range model.List(block.Lists) {
		var use func(name string)
		use = func(name string) {
			if _, done := out[name]; !done {
				out[name] = l
				for _, m := range members[name] {
					use(m)
				}
			}
		}
		use(l)
	}
	return out
}

func (s *Server) LookupThreat(ctx context.Context, r api.LookupThreatRequestObject) (api.LookupThreatResponseObject, error) {
	w, err := sought(r.Params.Value)
	if err != nil {
		return nil, err
	}
	c := s.engine.Effective()
	out := api.ThreatLookup{Value: w.value, Kind: w.kind, Verdict: api.ThreatLookupVerdictClear, Matches: []api.ThreatMatch{}, Hits: []api.ThreatEvent{}}
	note := func(format string, args ...any) {
		out.Notes = model.Ptr(append(model.List(out.Notes), fmt.Sprintf(format, args...)))
	}
	texts := []string{w.value}
	f := threatlog.Filter{Search: w.value, Since: time.Now().Add(-7 * 24 * time.Hour)}
	limit := lookupHits
	switch w.kind {
	case api.ThreatLookupKindAddress, api.ThreatLookupKindNetwork:
		s.lookAddress(c, w, &out)
		if w.kind == api.ThreatLookupKindNetwork {
			f.Search, limit = "", 0
		} else if country := s.threatReader(ctx).Who.Country(w.where.From); country != "" {
			out.Country = &country
		}
	case api.ThreatLookupKindDomain:
		s.lookDomain(ctx, c, w, &out, note)
	case api.ThreatLookupKindHash:
		var pairs []string
		for i := 0; i < len(w.value); i += 2 {
			pairs = append(pairs, w.value[i:i+2])
		}
		texts = append(texts, strings.Join(pairs, ":")) // as signatures write those of certificates
		note("Malware scanning has its own signatures, which cannot be searched")
	}
	if s.Ips != nil {
		found, searched, err := s.Ips.Search(texts...)
		out.Searched += searched
		if err != nil {
			note("Not all signatures could be searched: %s", err)
		} else if searched == 0 {
			note("No signatures are downloaded, because no policy inspects traffic")
		}
		for _, x := range found {
			m := api.ThreatMatch{Kind: api.ThreatMatchKindSignatures, List: x.Source, Entry: x.Title, Signature: &x.Signature, Category: &x.Category, Used: x.Action != ""}
			if m.Used {
				m.Action = &x.Action
			}
			out.Matches = append(out.Matches, m)
		}
	}
	for _, t := range s.threatsFound(ctx, f, limit) {
		if len(out.Hits) == lookupHits {
			break
		}
		if w.in(t) {
			out.Hits = append(out.Hits, t)
		}
	}
	return api.LookupThreat200JSONResponse(out), nil
}

// in reports whether a threat has what was searched for, and not only a text
// that looks like it.
func (w wanted) in(t api.ThreatEvent) bool {
	switch w.kind {
	case api.ThreatLookupKindAddress, api.ThreatLookupKindNetwork:
		for _, v := range []*string{t.Remote, t.Device} {
			if a, err := netip.ParseAddr(model.Str(v)); err == nil && ipset.Contains([]ipset.Range{w.where}, a.Unmap()) {
				return true
			}
		}
		return false
	case api.ThreatLookupKindDomain:
		return below(strings.ToLower(model.Str(t.Domain)), w.value)
	}
	return true
}

func (s *Server) lookAddress(c model.Config, w wanted, out *api.ThreatLookup) {
	contents := s.engine.Objects().Resolve(c)
	overlaps := func(rs []ipset.Range) []ipset.Range { return ipset.Overlapping(rs, w.where) }
	t, on := model.Threats(c)
	now := time.Now()
	for _, o := range model.List(t.Overrides) {
		if r, err := ipset.Parse(o.Value); err == nil && model.OverrideActive(o, now) && len(overlaps([]ipset.Range{r})) > 0 &&
			(out.Override == nil || o.Action == api.ThreatOverrideActionAllow && len(model.List(o.Lists)) == 0) {
			out.Override = &o
		}
	}
	used := inForce(c)
	for _, a := range c.Addresses {
		l, listed := used[a.Name]
		if model.Hidden(a.Name) || a.Type == api.AddressTypeGroup || a.Type != api.AddressTypeFeed && !listed {
			continue
		}
		out.Searched++
		m := api.ThreatMatch{Kind: api.ThreatMatchKindAddresses, List: a.Name, Used: listed}
		if listed {
			m.Action = model.Ptr(api.ThreatMatchAction(*model.ThreatRule(c, l).Action))
		}
		if a.Catalog != nil {
			if f, ok := feeds.Find(string(*a.Catalog)); ok {
				m.Title = &f.Title
			}
		}
		rs := overlaps(contents[a.Name])
		for _, r := range rs[:min(len(rs), lookupEntries)] {
			m.Entry, m.Since = r.String(), nil
			if since := s.engine.Objects().Since(a.Name, r); !since.IsZero() {
				m.Since = &since
			}
			out.Matches = append(out.Matches, m)
		}
	}
	if !on {
		return
	}
	set := func(v api.ThreatLookupVerdict, by string) { out.Verdict, out.By = v, &by }
	for _, o := range render.ThreatExceptions(c) {
		if len(overlaps(contents[o])) > 0 {
			if o == model.ThreatAllowed {
				o = model.ThreatOverrides
			}
			set(api.ThreatLookupVerdictAllowed, o)
			return
		}
	}
	logged := ""
	for _, l := range render.ThreatLists(c) {
		if len(overlaps(l.Ranges(contents))) == 0 {
			continue
		}
		if l.Action == api.ThreatRuleActionBlock {
			set(api.ThreatLookupVerdictBlocked, l.Name)
			return
		}
		if logged == "" {
			logged = l.Name
			set(api.ThreatLookupVerdictLogged, l.Name)
		}
	}
}

func (s *Server) lookDomain(ctx context.Context, c model.Config, w wanted, out *api.ThreatLookup, note func(string, ...any)) {
	if c.ThreatBlocking != nil {
		best := ""
		for _, o := range model.List(c.ThreatBlocking.Overrides) {
			// The entry closest to the name counts, as in the DNS server. Allow wins a tie.
			if d, ok := model.OverrideDomain(o); ok && model.OverrideActive(o, time.Now()) && below(w.value, d) &&
				(len(d) > len(best) || len(d) == len(best) && o.Action == api.ThreatOverrideActionAllow) {
				best, out.Override = d, &o
			}
		}
	}
	if s.DnsFilter == nil || !model.DnsFiltering(c) {
		out.Override = nil
		note("The DNS filter is off, so its lists were not searched")
		return
	}
	found, searched, err := s.DnsFilter.Lookup(ctx, w.value)
	out.Searched += searched
	if err != nil {
		note("The lists of the DNS filter could not be searched: %s", err)
	}
	set := func(v api.ThreatLookupVerdict, by string) { out.Verdict, out.By = v, &by }
	for _, x := range found {
		m := api.ThreatMatch{Kind: api.ThreatMatchKindDomains, List: x.List, Title: &x.Title, Entry: x.Entry, Used: x.Used}
		if x.Category != "" {
			m.Category = &x.Category
		}
		if x.Used {
			m.Action = model.Ptr(api.ThreatMatchActionBlock)
			if out.Verdict == api.ThreatLookupVerdictClear {
				set(api.ThreatLookupVerdictBlocked, x.Title)
			}
		}
		out.Matches = append(out.Matches, m)
	}
	for _, d := range model.Domains(c, model.List(c.DnsFilter.Allow)) {
		if below(w.value, strings.ToLower(strings.Trim(d, "."))) {
			set(api.ThreatLookupVerdictAllowed, "dns-filter")
		}
	}
	if o := out.Override; o != nil {
		v := api.ThreatLookupVerdictBlocked
		if o.Action == api.ThreatOverrideActionAllow {
			v = api.ThreatLookupVerdictAllowed
		}
		set(v, model.ThreatOverrides)
	}
}

func (s *Server) RefreshThreatSource(_ context.Context, r api.RefreshThreatSourceRequestObject) (api.RefreshThreatSourceResponseObject, error) {
	err := s.engine.Objects().Refresh(r.Name)
	if errors.Is(err, objects.ErrTooSoon) {
		return nil, fail(http.StatusConflict, "%s was just downloaded, and its maker allows no more downloads for now", r.Name)
	} else if errors.Is(err, objects.ErrNotFound) {
		return nil, fail(http.StatusNotFound, "There is no address list %q", r.Name)
	} else if err != nil {
		return nil, err
	}
	return api.RefreshThreatSource204Response{}, nil
}

// resolvers are DNS servers that many networks use. A list that has one of them
// stops harmless traffic.
var resolvers = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
	"2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9"}

// comparison is what address lists have in common. It only changes with them.
type comparison struct {
	changes int
	overlap map[string][]api.ThreatOverlap
	unique  map[string]int
}

// inBoth counts how many of the networks in a are, also in part, in b.
func inBoth(a, b []ipset.Range) int {
	n := 0
	for _, r := range a {
		if len(ipset.Overlapping(b, r)) > 0 {
			n++
		}
	}
	return n
}

func compare(names []string, contents objects.Contents) comparison {
	out := comparison{overlap: map[string][]api.ThreatOverlap{}, unique: map[string]int{}}
	for _, a := range names {
		var others []ipset.Range
		l := []api.ThreatOverlap{}
		for _, b := range names {
			if a == b {
				continue
			}
			others = append(others, contents[b]...)
			if n := inBoth(contents[a], contents[b]); n > 0 {
				l = append(l, api.ThreatOverlap{List: b, Entries: n})
			}
		}
		slices.SortStableFunc(l, func(x, y api.ThreatOverlap) int { return y.Entries - x.Entries })
		out.overlap[a], out.unique[a] = l, len(contents[a])-inBoth(contents[a], ipset.Merge(others))
	}
	return out
}

// hints finds signs that a list stops something harmless.
func hints(c model.Config, a api.Address, rs []ipset.Range) []string {
	var out []string
	has := func(v string) bool {
		x, err := ipset.Parse(v)
		return err == nil && x.From == x.To && ipset.Contains(rs, x.From)
	}
	own := map[string]bool{}
	for _, d := range append(slices.Clone(model.List(c.System.DnsServers)), c.Dns.Forwarders...) {
		if own[d] = true; has(d) {
			out = append(out, d+" is in it, a DNS server that this firewall uses")
		}
	}
	for _, d := range resolvers {
		if !own[d] && has(d) {
			out = append(out, d+" is in it, a public DNS server that many devices use")
		}
	}
	t, _ := model.Threats(c)
	allowed := 0
	for _, o := range model.List(t.Overrides) {
		if r, err := ipset.Parse(o.Value); err == nil && o.Action == api.ThreatOverrideActionAllow && len(ipset.Overlapping(rs, r)) > 0 {
			allowed++
		}
	}
	if allowed > 1 {
		out = append(out, fmt.Sprintf("You allowed %d entries that it has", allowed))
	}
	return out
}
