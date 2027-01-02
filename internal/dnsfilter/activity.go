package dnsfilter

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// What the filter did and how its lists and zones are, for our own pages and
// the command line.

var (
	// ErrOff says that there is nothing to ask.
	ErrOff = errors.New("DNS filtering is off")
	// ErrStarting says that the filter does not answer yet.
	ErrStarting = errors.New("the DNS filter is starting. Try again in a moment")
	// ErrUnknown says that the filter has no such thing.
	ErrUnknown = errors.New("the DNS filter does not know this name. Commit it first if it is new")
)

// spans are the ranges as the filter calls them.
var spans = map[api.DnsRange]struct {
	name string
	long time.Duration
}{api.DnsRangeHour: {"1h", time.Hour}, api.DnsRangeDay: {"24h", 24 * time.Hour}, api.DnsRangeWeek: {"7d", 7 * 24 * time.Hour}}

const topLength = "20"

// ask is call for somebody who looks at a page.
func (m *Manager) ask(ctx context.Context, method, path string, body, out any) error {
	if m.settings() == nil {
		return ErrOff
	}
	err := m.call(ctx, method, path, body, out)
	var no *refusal
	if err != nil && ctx.Err() == nil && (!errors.As(err, &no) || no.code >= 500 || no.code == http.StatusUnauthorized) {
		return ErrStarting
	}
	return err
}

type counted struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// Activity counts what was asked. name finds the name of a device.
func (m *Manager) Activity(ctx context.Context, r api.DnsRange, name func(address string) string) (api.DnsActivity, error) {
	span, ok := spans[r]
	if !ok {
		span = spans[api.DnsRangeHour]
	}
	var past struct {
		Step   int `json:"step_seconds"`
		Points []struct {
			At      time.Time `json:"at"`
			Asked   float64   `json:"qps"`
			Blocked float64   `json:"blocked_qps"`
			Hit     float64   `json:"cache_hit_ratio"`
			Stale   float64   `json:"cache_stale_ratio"`
			Half    float64   `json:"p50_ms"`
		} `json:"points"`
	}
	if err := m.ask(ctx, http.MethodGet, "/dashboard/series?range="+span.name, nil, &past); err != nil {
		return api.DnsActivity{}, err
	}
	var top struct {
		Names      []counted `json:"domains"`
		Blocked    []counted `json:"blocked_domains"`
		Devices    []counted `json:"clients"`
		Categories []counted `json:"categories"`
	}
	if err := m.ask(ctx, http.MethodGet, "/dashboard/top?limit="+topLength+"&range="+span.name, nil, &top); err != nil {
		return api.DnsActivity{}, err
	}
	out := api.DnsActivity{StepSeconds: past.Step, Questions: []float64{}, Blocked: []float64{}, Cached: []float64{}, Milliseconds: []float64{}}
	out.From = time.Now().Add(-span.long)
	if len(past.Points) > 0 {
		out.From = past.Points[0].At
	}
	var asked, blocked float64
	for _, p := range past.Points {
		n, b := p.Asked*float64(past.Step), p.Blocked*float64(past.Step)
		asked, blocked = asked+n, blocked+b
		cached, half := min(1, p.Hit+p.Stale), p.Half
		if p.Asked == 0 {
			cached, half = -1, -1
		}
		out.Questions, out.Blocked = append(out.Questions, n), append(out.Blocked, b)
		out.Cached, out.Milliseconds = append(out.Cached, cached), append(out.Milliseconds, half)
	}
	out.TotalQuestions, out.TotalBlocked = int64(asked+0.5), int64(blocked+0.5)
	list := func(l []counted, name func(string) string) []api.Counted {
		all := []api.Counted{}
		for _, x := range l {
			x.Key = shortName(x.Key)
			if x.Key == "" || x.Key == render.DnsFilterProbe {
				continue
			}
			c := api.Counted{Key: x.Key, Count: x.Count}
			if name != nil {
				c.Name = some(name(x.Key))
			}
			all = append(all, c)
		}
		return all
	}
	out.Names, out.BlockedNames, out.Devices, out.Categories = list(top.Names, nil), list(top.Blocked, nil), list(top.Devices, name), list(top.Categories, nil)
	return out, nil
}

// record is a line of the log of the filter.
type record struct {
	Time     time.Time `json:"time"`
	Client   string    `json:"client"`
	Name     string    `json:"name"`
	Type     string    `json:"qtype"`
	Code     string    `json:"rcode"`
	Cache    string    `json:"cache"`
	Filter   string    `json:"filter"`
	Source   string    `json:"source"`
	Upstream string    `json:"upstream"`
	Micros   float64   `json:"duration_us"`
	Category string    `json:"category"`
	List     string    `json:"list_name"`
	Rule     string    `json:"rule"`
	Group    string    `json:"policy_group_name"`
	Zone     string    `json:"rpz_zone_name"`
	Answer   string    `json:"rewrite_answer"`
}

func (r record) result() api.DnsResult {
	switch {
	case r.Filter == "blocked":
		return api.DnsResultBlocked
	case r.Filter == "rewritten":
		return api.DnsResultChanged
	case r.Code == "SERVFAIL":
		return api.DnsResultFailed
	}
	return api.DnsResultAnswered
}

// by says what decided about a question, if it was not just answered.
func (r record) by() string {
	switch r.Source {
	case "rpz":
		return shortName(r.Zone)
	case "rewrite":
		return r.Answer
	case "acl":
		return "access control"
	case "rebind":
		return "rebinding protection"
	case "allowlist":
		return "never blocked"
	}
	// The lists of the catalogue are called catalog:<category>:<list> there.
	return r.List[strings.LastIndex(r.List, ":")+1:]
}

// Questions reads the log.
func (m *Manager) Questions(ctx context.Context, p api.GetDnsQuestionsParams, name func(address string) string) (api.DnsQuestions, error) {
	span := spans[api.DnsRangeDay]
	if p.Range != nil {
		if s, ok := spans[*p.Range]; ok {
			span = s
		}
	}
	limit := 100
	if p.Limit != nil {
		limit = min(500, max(1, *p.Limit))
	}
	v := url.Values{"from": {time.Now().Add(-span.long).UTC().Format(time.RFC3339Nano)}, "limit": {strconv.Itoa(limit)}}
	set := func(key string, s *string) {
		if t := strings.TrimSpace(model.Str(s)); t != "" {
			v.Set(key, t)
		}
	}
	set("client", p.Device)
	set("name", p.Name)
	set("category", p.Category)
	set("cursor", p.After)
	if p.Result != nil {
		switch *p.Result {
		case api.DnsResultBlocked:
			v.Set("filter", "blocked")
		case api.DnsResultChanged:
			v.Set("filter", "rewritten")
		case api.DnsResultFailed:
			v.Set("rcode", "SERVFAIL")
		case api.DnsResultAnswered:
			v["filter"] = []string{"none", "allowed"}
		}
	}
	var page struct {
		Records []record `json:"records"`
		Next    *string  `json:"next_cursor"`
	}
	if err := m.ask(ctx, http.MethodGet, "/query-log?"+v.Encode(), nil, &page); err != nil {
		return api.DnsQuestions{}, err
	}
	out := api.DnsQuestions{Questions: []api.DnsQuestion{}}
	if model.Str(page.Next) != "" {
		out.Next = page.Next
	}
	for _, r := range page.Records {
		asked := shortName(r.Name)
		if asked == render.DnsFilterProbe || p.Result != nil && r.result() != *p.Result {
			continue
		}
		out.Questions = append(out.Questions, api.DnsQuestion{Time: r.Time, Device: r.Client, DeviceName: some(name(r.Client)), Name: asked, Type: r.Type, Code: r.Code, Result: r.result(),
			Cached: r.Cache == "hit" || r.Cache == "stale", Milliseconds: r.Micros / 1000, By: some(r.by()), Category: some(r.Category), Group: some(r.Group), Rule: some(shortName(r.Rule)), Server: some(r.Upstream)})
	}
	return out, nil
}

type listState struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	URL      string     `json:"url"`
	Enabled  bool       `json:"enabled"`
	Entries  int        `json:"entry_count"`
	Updated  *time.Time `json:"last_success_at"`
	Error    string     `json:"last_error"`
	Category *string    `json:"category_key"`
}

type categoryState struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Mode        string `json:"mode"`
	Sources     []struct {
		listState
		Key        string `json:"key"`
		List       string `json:"list_id"`
		License    string `json:"license"`
		LicenseURL string `json:"license_url"`
		Credit     string `json:"attribution"`
		Commercial bool   `json:"commercial_use"`
		Notice     string `json:"notice"`
	} `json:"sources"`
}

// Lists tells how the lists are.
func (m *Manager) Lists(ctx context.Context) (api.DnsListsStatus, error) {
	out := api.DnsListsStatus{Categories: []api.DnsCategoryStatus{}, Lists: []api.DnsListStatus{}}
	var own []listState
	var categories []categoryState
	if err := m.ask(ctx, http.MethodGet, "/filter-lists", nil, &own); err != nil {
		return out, err
	}
	if err := m.ask(ctx, http.MethodGet, "/filter-categories", nil, &categories); err != nil {
		return out, err
	}
	for _, x := range own {
		if x.Category == nil {
			out.Lists = append(out.Lists, api.DnsListStatus{Name: x.Name, Title: x.Name, Used: x.Enabled, Entries: x.Entries, Updated: x.Updated, Error: some(x.Error), Url: some(x.URL)})
		}
	}
	for _, c := range categories {
		s := api.DnsCategoryStatus{Name: c.Key, Title: c.Name, Description: c.Description, Lists: []api.DnsListStatus{}}
		for _, x := range c.Sources {
			l := api.DnsListStatus{Name: x.Key, Title: x.Name, Used: x.Enabled && c.Mode != "off", Entries: x.Entries, Updated: x.Updated, Error: some(x.Error), Url: some(x.URL),
				License: some(x.License), LicenseUrl: some(x.LicenseURL), Credit: some(x.Credit), Notice: some(x.Notice)}
			if !x.Commercial {
				l.NotCommercial = model.Ptr(true)
			}
			s.Lists = append(s.Lists, l)
		}
		out.Categories = append(out.Categories, s)
	}
	return out, nil
}

// Refresh downloads a list now.
func (m *Manager) Refresh(ctx context.Context, name string) error {
	var own []listState
	var categories []categoryState
	if err := m.ask(ctx, http.MethodGet, "/filter-lists", nil, &own); err != nil {
		return err
	}
	if err := m.ask(ctx, http.MethodGet, "/filter-categories", nil, &categories); err != nil {
		return err
	}
	id := ""
	for _, c := range categories {
		for _, x := range c.Sources {
			if x.Key == name {
				id = x.List
			}
		}
	}
	for _, x := range own { // a name of one's own counts first
		if x.Category == nil && x.Name == name {
			id = x.ID
		}
	}
	if id == "" {
		return ErrUnknown
	}
	return m.ask(ctx, http.MethodPost, "/filter-lists/"+url.PathEscape(id)+"/refresh", nil, nil)
}

type zoneState struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Serial    int64  `json:"serial"`
	Signed    bool   `json:"dnssec_enabled"`
	Views     int    `json:"view_count"`
	View      string `json:"view_name"`
	State     string `json:"state"`
	Secondary *struct {
		Updated *time.Time `json:"last_success_at"`
		Expired bool       `json:"expired"`
		Error   string     `json:"last_error"`
	} `json:"secondary_status"`
}

type zoneKey struct {
	ID       string `json:"id"`
	Role     string `json:"role"`
	Tag      int    `json:"key_tag"`
	State    string `json:"state"`
	AtParent string `json:"ds_state"`
}

func (m *Manager) zoneKeys(ctx context.Context, zone string) (keys []zoneKey, ds []string, err error) {
	var signed struct {
		Keys []zoneKey `json:"keys"`
		DS   []string  `json:"ds"`
	}
	err = m.ask(ctx, http.MethodGet, "/zones/"+url.PathEscape(zone)+"/dnssec", nil, &signed)
	return signed.Keys, signed.DS, err
}

type blockZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	File   *int64 `json:"file_records"`
	Status []struct {
		Records int64      `json:"records"`
		Hits    int64      `json:"hits"`
		Serial  int64      `json:"serial"`
		Updated *time.Time `json:"last_success"`
		Error   string     `json:"last_error"`
	} `json:"status"`
}

// Zones tells how the zones are that the filter answers for.
func (m *Manager) Zones(ctx context.Context) (api.DnsZonesStatus, error) {
	out := api.DnsZonesStatus{Zones: []api.DnsZoneStatus{}}
	var zones []zoneState
	if err := m.ask(ctx, http.MethodGet, "/zones", nil, &zones); err != nil {
		return out, err
	}
	add := func(z zoneState) error {
		s := api.DnsZoneStatus{Name: shortName(z.Name), Kind: api.DnsZoneStatusKind(z.Kind), View: some(z.View), Serial: &z.Serial, Signed: &z.Signed}
		if z.State == "staged" {
			s.Waiting = model.Ptr(true)
		}
		if x := z.Secondary; x != nil {
			s.Updated, s.Error, s.Expired = x.Updated, some(x.Error), &x.Expired
		}
		if z.Signed {
			keys, ds, err := m.zoneKeys(ctx, z.ID)
			if err != nil {
				return err
			}
			l := []api.DnsZoneKey{}
			for _, k := range keys {
				if k.State != "removed" {
					l = append(l, api.DnsZoneKey{Tag: k.Tag, Main: k.Role == "ksk", State: k.State, Waiting: k.AtParent == "pending"})
				}
			}
			s.Keys, s.Ds = &l, &ds
		}
		out.Zones = append(out.Zones, s)
		return nil
	}
	for _, z := range zones {
		if z.View != "" {
			continue // it comes with its zone
		}
		if err := add(z); err != nil {
			return out, err
		}
		if z.Views == 0 {
			continue
		}
		var views struct {
			Items []struct {
				zoneState
				View    string `json:"name"` // the name of the view, not of the zone
				Default bool   `json:"is_default"`
			} `json:"items"`
		}
		if err := m.ask(ctx, http.MethodGet, "/zones/"+url.PathEscape(z.ID)+"/views", nil, &views); err != nil {
			return out, err
		}
		for _, v := range views.Items {
			if v.Default {
				continue
			}
			v.Name, v.zoneState.View = z.Name, v.View
			if err := add(v.zoneState); err != nil {
				return out, err
			}
		}
	}
	var blocked []blockZone
	if err := m.ask(ctx, http.MethodGet, "/rpz-zones", nil, &blocked); err != nil {
		return out, err
	}
	for _, z := range blocked {
		s := api.DnsZoneStatus{Name: shortName(z.Name), Kind: api.DnsZoneStatusKindBlockList, Records: z.File}
		for _, e := range z.Status {
			s.Serial, s.Hits, s.Records, s.Updated, s.Error = &e.Serial, &e.Hits, &e.Records, e.Updated, some(e.Error)
		}
		out.Zones = append(out.Zones, s)
	}
	var catalogs []struct {
		Name    string     `json:"name"`
		Broken  string     `json:"broken_reason"`
		Read    *time.Time `json:"processed_at"`
		Members []struct {
			Name  string `json:"name"`
			Issue string `json:"issue"`
		} `json:"members"`
	}
	if err := m.ask(ctx, http.MethodGet, "/catalog-zones", nil, &catalogs); err != nil {
		return out, err
	}
	for _, c := range catalogs {
		members, wrong := []string{}, c.Broken
		for _, x := range c.Members {
			members = append(members, shortName(x.Name))
			if wrong == "" && x.Issue != "" {
				wrong = shortName(x.Name) + ": " + x.Issue
			}
		}
		// The catalog is a zone too, and here it counts as what it is.
		out.Zones = slices.DeleteFunc(out.Zones, func(z api.DnsZoneStatus) bool {
			return z.Kind != api.DnsZoneStatusKindBlockList && z.Name == shortName(c.Name)
		})
		out.Zones = append(out.Zones, api.DnsZoneStatus{Name: shortName(c.Name), Kind: api.DnsZoneStatusKindCatalog, Members: &members, Updated: c.Read, Error: some(wrong)})
	}
	return out, nil
}

// RunZone does something with a zone now. It changes nothing that the
// configuration has: the keys of zones stay in the filter.
func (m *Manager) RunZone(ctx context.Context, name string, action api.RunDnsZoneActionParamsAction) error {
	is := func(s string) bool { return domain(s) == domain(name) }
	var zones []zoneState
	if err := m.ask(ctx, http.MethodGet, "/zones", nil, &zones); err != nil {
		return err
	}
	i := slices.IndexFunc(zones, func(z zoneState) bool { return is(z.Name) && z.View == "" })
	if i < 0 {
		if action == api.RunDnsZoneActionParamsActionRefresh {
			var blocked []blockZone
			if err := m.ask(ctx, http.MethodGet, "/rpz-zones", nil, &blocked); err != nil {
				return err
			}
			if n := slices.IndexFunc(blocked, func(z blockZone) bool { return is(z.Name) }); n >= 0 {
				return m.ask(ctx, http.MethodPost, "/rpz-zones/"+url.PathEscape(blocked[n].ID)+"/refresh", nil, nil)
			}
		}
		return ErrUnknown
	}
	at := "/zones/" + url.PathEscape(zones[i].ID)
	switch action {
	case api.RunDnsZoneActionParamsActionRefresh:
		return m.ask(ctx, http.MethodPost, at+"/refresh", nil, nil)
	case api.RunDnsZoneActionParamsActionRenewKey:
		return m.ask(ctx, http.MethodPost, at+"/dnssec/rollovers", map[string]string{"role": "zsk"}, nil)
	case api.RunDnsZoneActionParamsActionRenewMainKey:
		return m.ask(ctx, http.MethodPost, at+"/dnssec/rollovers", map[string]string{"role": "ksk"}, nil)
	}
	keys, _, err := m.zoneKeys(ctx, zones[i].ID)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if k.Role == "ksk" && k.AtParent == "pending" {
			return m.ask(ctx, http.MethodPost, at+"/dnssec/rollovers/ds-published", map[string]string{"key_id": k.ID}, nil)
		}
	}
	return errors.New("no key of this zone waits for the domain above")
}
