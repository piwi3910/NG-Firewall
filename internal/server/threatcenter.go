package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/feeds"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/threatlog"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

const (
	// An open page asks every two seconds. What costs more is kept for a moment.
	threatNames     = 30 * time.Second
	threatQuestions = 5 * time.Second
	countriesRetry  = 15 * time.Minute

	allowedThreats = "threat-allowlist"
	blockedThreats = "threat-blocklist"
)

// threatCenter keeps what the page needs again and again. It is empty until
// somebody asks for it.
type threatCenter struct {
	mu        sync.Mutex
	who       *directory
	whoUntil  time.Time
	countries *feeds.Lookup
	asked     time.Time
	questions map[api.DnsRange]asked
}

type asked struct {
	until time.Time
	list  []api.DnsQuestion
}

// insiders is part of a threatlog.Reader.
type insiders struct {
	d         *directory
	countries *feeds.Lookup
}

func (i insiders) Local(a netip.Addr) bool              { return i.d.local(a) }
func (i insiders) Name(a netip.Addr) (name, mac string) { return i.d.name(a.String()) }
func (i insiders) Country(a netip.Addr) string          { return i.countries.Country(a) }

// threatReader knows the devices and countries of now.
func (s *Server) threatReader(ctx context.Context) threatlog.Reader {
	t := &s.threatCenter
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.who == nil || time.Now().After(t.whoUntil) {
		t.who, t.whoUntil = s.look(ctx, s.engine.Effective()), time.Now().Add(threatNames)
	}
	countries := t.countries
	if l := s.Reports.countries.Load(); l != nil {
		countries = l
	} else if (countries == nil && time.Since(t.asked) > countriesRetry) || time.Since(t.asked) > countriesEvery {
		t.asked = time.Now()
		go func() {
			l, err := s.engine.Objects().Lookup(context.WithoutCancel(ctx))
			if err != nil {
				slog.Warn("threats will not show countries for now", "error", err)
				return
			}
			t.mu.Lock()
			t.countries = l
			t.mu.Unlock()
		}()
	}
	r := threatlog.Reader{Who: insiders{t.who, countries}, Category: func(string) string { return "" }, Website: func(reason string) bool {
		return reason == websites.Title(string(api.WebCategoryNameMalware)) || reason == websites.Title(string(api.WebCategoryNamePhishing))
	}}
	if s.Ips != nil {
		r.Category = s.Ips.Category
	}
	return r
}

// dnsThreats asks the DNS filter for the newest names it blocked for security.
func (s *Server) dnsThreats(ctx context.Context, back time.Duration) []api.DnsQuestion {
	if s.DnsFilter == nil {
		return nil
	}
	span := api.DnsRangeWeek
	if back <= time.Hour {
		span = api.DnsRangeHour
	} else if back <= 24*time.Hour {
		span = api.DnsRangeDay
	}
	t := &s.threatCenter
	t.mu.Lock()
	x, ok := t.questions[span]
	t.mu.Unlock()
	if ok && time.Now().Before(x.until) {
		return x.list
	}
	x = asked{until: time.Now().Add(threatQuestions)}
	for _, c := range threatlog.DNSCategories {
		p := api.GetDnsQuestionsParams{Category: &c, Range: &span, Result: model.Ptr(api.DnsResultBlocked), Limit: model.Ptr(500)}
		q, err := s.DnsFilter.Questions(ctx, p, func(string) string { return "" })
		if err != nil {
			break // off or starting, which the page about it shows
		}
		x.list = append(x.list, q.Questions...)
	}
	t.mu.Lock()
	if t.questions == nil {
		t.questions = map[api.DnsRange]asked{}
	}
	t.questions[span] = x
	t.mu.Unlock()
	return x.list
}

// threats finds the newest threats, at most limit unless that is zero.
func (s *Server) threatsFound(ctx context.Context, f threatlog.Filter, limit int) []api.ThreatEvent {
	r := s.threatReader(ctx)
	out := []api.ThreatEvent{}
	if f.Source != api.ThreatOriginDns {
		s.Traffic.Each(traffic.Query{Since: f.Since, Until: f.Until}, func(e api.Event) bool {
			if t, ok := r.Read(e); ok && r.Fits(f, t) {
				out = append(out, t)
			}
			return limit == 0 || len(out) < limit
		})
	}
	if f.Source == "" || f.Source == api.ThreatOriginDns {
		back := 24 * time.Hour
		if !f.Since.IsZero() {
			back = time.Since(f.Since)
		}
		for _, q := range s.dnsThreats(ctx, back) {
			if t, ok := r.Question(q); ok && r.Fits(f, t) {
				out = append(out, t)
			}
		}
		slices.SortStableFunc(out, func(a, b api.ThreatEvent) int { return b.Time.Compare(a.Time) })
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *Server) GetThreatEvents(ctx context.Context, r api.GetThreatEventsRequestObject) (api.GetThreatEventsResponseObject, error) {
	p := r.Params
	limit, err := between("limit", p.Limit, 1, 1000, 100)
	if err != nil {
		return nil, err
	}
	f := threatlog.Filter{Device: strings.TrimSpace(model.Str(p.Device)), Search: model.Str(p.Search), Blocked: p.Blocked}
	if p.Source != nil {
		if f.Source = *p.Source; f.Source != "" && !f.Source.Valid() {
			return nil, fail(http.StatusUnprocessableEntity, "%q is not a part of the firewall that finds threats", f.Source)
		}
	}
	if p.Since != nil {
		f.Since = *p.Since
	}
	if p.Until != nil {
		f.Until = *p.Until
	}
	return api.GetThreatEvents200JSONResponse(s.threatsFound(ctx, f, limit)), nil
}

func (s *Server) GetThreatSummary(ctx context.Context, r api.GetThreatSummaryRequestObject) (api.GetThreatSummaryResponseObject, error) {
	hours, err := between("hours", r.Params.Hours, 1, 168, 24)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	since := now.Add(-time.Duration(hours) * time.Hour)
	if old := s.Traffic.Forgot(); old.After(since) {
		since = old
	}
	return api.GetThreatSummary200JSONResponse(threatlog.Summary(s.threatsFound(ctx, threatlog.Filter{Since: since}, 0), since, now)), nil
}

func (s *Server) GetThreatSources(ctx context.Context, _ api.GetThreatSourcesRequestObject) (api.GetThreatSourcesResponseObject, error) {
	c := s.engine.Effective()
	out := api.GetThreatSources200JSONResponse{}
	st := api.IpsStatus{}
	if s.Ips != nil {
		st = s.Ips.Status(ctx)
	}
	for _, x := range model.List(model.IpsSettings(c).Sources) {
		t := api.ThreatSource{Kind: api.ThreatSourceKindSignatures, Name: x.Name, Used: len(st.Sources) > 0}
		name := model.DefaultIpsSource.Name
		if x.Url != model.DefaultIpsSource.Url {
			name = ""
		}
		if x.Catalog != nil && *x.Catalog != "" {
			name = string(*x.Catalog)
		}
		if f, ok := feeds.FindSignatures(name); ok {
			t.Catalog, t.Title = &f.Name, &f.Title
		}
		for _, y := range st.Sources {
			if y.Name == x.Name {
				t.Entries, t.Updated, t.Added, t.Changed, t.Error = y.Signatures, y.Updated, y.Added, y.Changed, y.Error
			}
		}
		out = append(out, t)
	}
	block, on := model.Threats(c)
	members := map[string][]string{}
	for _, a := range c.Addresses {
		members[a.Name] = model.List(a.Members)
	}
	used := map[string]bool{}
	var use func(name string)
	use = func(name string) {
		if !used[name] {
			used[name] = true
			for _, m := range members[name] {
				use(m)
			}
		}
	}
	if on {
		for _, l := range model.List(block.Lists) {
			use(l)
		}
	}
	for _, a := range c.Addresses {
		if a.Type != api.AddressTypeFeed {
			continue
		}
		t := api.ThreatSource{Kind: api.ThreatSourceKindAddresses, Name: a.Name, Used: used[a.Name]}
		if a.Catalog != nil {
			if f, ok := feeds.Find(string(*a.Catalog)); ok {
				t.Catalog, t.Title = &f.Name, &f.Title
			}
		}
		for _, o := range s.engine.Objects().Status(a.Name) {
			t.Entries, t.Updated, t.Error = o.Count, o.Updated, o.Error
		}
		out = append(out, t)
	}
	if s.DnsFilter != nil {
		if l, err := s.DnsFilter.Lists(ctx); err == nil {
			for _, g := range l.Categories {
				if !slices.Contains(threatlog.DNSCategories, g.Name) {
					continue
				}
				for _, x := range g.Lists {
					out = append(out, api.ThreatSource{Kind: api.ThreatSourceKindDomains, Name: x.Name, Title: &x.Title, Entries: x.Entries, Used: x.Used, Updated: x.Updated, Error: x.Error})
				}
			}
		}
	}
	return out, nil
}

// decide makes the change for a decision about a threat. It returns what it did.
func (s *Server) decide(c *model.Config, d api.ThreatDecision, local func(netip.Addr) bool) (string, error) {
	allow, value := d.Action == api.ThreatDecisionActionAllow, strings.TrimSpace(d.Value)
	if !d.Action.Valid() {
		return "", wrong("action", "Choose allow or block")
	}
	did := "blocked from now on"
	if allow {
		did = "allowed from now on"
	}
	switch d.About {
	case api.ThreatDecisionAboutSignature:
		action := api.IpsExceptionActionBlock
		if allow {
			action, did = api.IpsExceptionActionIgnore, "ignored from now on"
		}
		ips := ipsOf(c)
		l := slices.Clone(model.List(ips.Exceptions))
		if i := slices.IndexFunc(l, func(x api.IpsException) bool { return x.Signature == value }); i >= 0 {
			l[i].Action, l[i].Disabled = action, nil
		} else {
			l = append(l, api.IpsException{Signature: value, Action: action})
		}
		ips.Exceptions = &l
		return "Signature " + value + " is " + did, nil
	case api.ThreatDecisionAboutCategory:
		action := api.IpsCategoryActionBlock
		if allow {
			action, did = api.IpsCategoryActionIgnore, "ignored from now on"
		}
		ips := ipsOf(c)
		l := slices.Clone(model.List(ips.Categories))
		i := slices.IndexFunc(l, func(x api.IpsCategory) bool { return x.Name == value })
		if i < 0 {
			i, l = len(l), append(l, api.IpsCategory{Name: value})
		}
		if l[i].Action, l[i].Disabled = &action, nil; allow {
			l[i].Zones = nil
		}
		ips.Categories = &l
		return "Category " + value + " is " + did, nil
	case api.ThreatDecisionAboutAddress:
		a, err := netip.ParseAddr(value)
		if err != nil {
			return "", wrong("value", "%q is not an address", value)
		}
		a = a.Unmap()
		if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || local(a) {
			return "", wrong("value", "%s is not on the internet. Use quarantine to cut a device off", a)
		}
		if _, on := model.Threats(*c); !on {
			return "", fail(http.StatusConflict, "Threat blocking is off. Turn it on first")
		}
		c.ThreatBlocking = model.Ptr(*c.ThreatBlocking)
		t := c.ThreatBlocking
		if allow {
			t.Lists = drop(c, blockedThreats, a, t.Lists)
			t.Exceptions = put(c, allowedThreats, a, t.Exceptions)
		} else {
			t.Exceptions = drop(c, allowedThreats, a, t.Exceptions)
			t.Lists = put(c, blockedThreats, a, t.Lists)
		}
		return a.String() + " is " + did, nil
	case api.ThreatDecisionAboutDomain:
		if !allow {
			return "", wrong("action", "A domain can only be allowed. Block domains with a list of the DNS filter or with a web filter")
		}
		if c.DnsFilter == nil || !model.Bool(c.DnsFilter.Enabled) {
			return "", fail(http.StatusConflict, "The DNS filter is off")
		}
		value = strings.ToLower(strings.TrimSuffix(value, "."))
		if !model.HostName(value) {
			return "", wrong("value", "%q is not a domain", value)
		}
		c.DnsFilter = model.Ptr(*c.DnsFilter)
		if l := model.List(c.DnsFilter.Allow); !slices.Contains(l, value) {
			c.DnsFilter.Allow = model.Ptr(append(slices.Clone(l), value))
		}
		return value + " is " + did, nil
	}
	return "", wrong("about", "Choose signature, category, address or domain")
}

func ipsOf(c *model.Config) *api.Ips {
	if c.Ips == nil {
		c.Ips = &api.Ips{}
	}
	c.Ips = model.Ptr(*c.Ips)
	return c.Ips
}

func ownList(c *model.Config, name string) int {
	return slices.IndexFunc(c.Addresses, func(x api.Address) bool { return x.Name == name && x.Type == api.AddressTypeStatic })
}

// put adds a to the object with a name, and that to a list of objects.
func put(c *model.Config, name string, a netip.Addr, list *[]string) *[]string {
	c.Addresses = slices.Clone(c.Addresses)
	if i := ownList(c, name); i < 0 {
		c.Addresses = append(c.Addresses, api.Address{Name: name, Type: api.AddressTypeStatic, Values: &[]string{a.String()}, Description: model.Ptr("Made from the threat center")})
	} else if l := model.List(c.Addresses[i].Values); !slices.Contains(l, a.String()) {
		c.Addresses[i].Values = model.Ptr(append(slices.Clone(l), a.String()))
	}
	if l := model.List(list); !slices.Contains(l, name) {
		return model.Ptr(append(slices.Clone(l), name))
	}
	return list
}

// drop takes a out of the object with a name. An empty object goes, and leaves the list.
func drop(c *model.Config, name string, a netip.Addr, list *[]string) *[]string {
	i := ownList(c, name)
	if i < 0 {
		return list
	}
	old := model.List(c.Addresses[i].Values)
	l := slices.DeleteFunc(slices.Clone(old), func(v string) bool { return v == a.String() })
	if len(l) == len(old) {
		return list
	}
	c.Addresses = slices.Clone(c.Addresses)
	if len(l) > 0 {
		c.Addresses[i].Values = &l
		return list
	}
	c.Addresses = slices.Delete(c.Addresses, i, i+1)
	return model.Ptr(slices.DeleteFunc(slices.Clone(model.List(list)), func(n string) bool { return n == name }))
}

func (s *Server) DecideThreat(ctx context.Context, r api.DecideThreatRequestObject) (api.DecideThreatResponseObject, error) {
	local := s.look(ctx, s.engine.Effective())
	var out api.ThreatDecisionResult
	change := func(c *model.Config) (err error) {
		out.Text, err = s.decide(c, *r.Body, func(a netip.Addr) bool { return local.local(a) || local.own(a) })
		return err
	}
	v, err := s.engine.Change(ctx, from(ctx).Name, "Decision in the threat center", 0, guarded(guarded(change, watch(ctx)), s.managed))
	if err != nil && !errors.Is(err, engine.ErrNoChanges) {
		return nil, err
	}
	from(ctx).detail = cmp.Or(out.Text, fmt.Sprintf("%s %s %s", r.Body.Action, r.Body.About, r.Body.Value))
	if err == nil {
		out.Version = &v.Version
	}
	return api.DecideThreat200JSONResponse(out), nil
}
