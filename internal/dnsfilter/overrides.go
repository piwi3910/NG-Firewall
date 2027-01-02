package dnsfilter

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The overrides of threat blocking also name domains. The filter gets those that
// are allowed with its own, and dnsmasq asks nobody about those that are blocked.
// They count without threat blocking, because the filter has threats of its own.

// override refreshes which domains are allowed and blocked now, and reports
// whether the settings of the filter changed. The caller holds mu.
func (m *Manager) override() bool {
	if m.base == nil {
		m.allowed, m.blocked = nil, nil
		return false
	}
	var allowed, blocked []string
	now := time.Now()
	for _, o := range m.overrides {
		d, ok := model.OverrideDomain(o)
		switch {
		case !ok || !model.OverrideActive(o, now):
		case o.Action == api.ThreatOverrideActionAllow:
			allowed = append(allowed, d)
		default:
			blocked = append(blocked, d)
		}
	}
	m.blocked = blocked
	if m.config != nil && slices.Equal(allowed, m.allowed) {
		return false
	}
	m.allowed = allowed
	f := *m.base
	f.Allow = with(f.Allow, allowed)
	if f.Groups != nil && len(allowed) > 0 {
		// The list of a group counts instead of the one for everybody.
		f.Groups = model.Ptr(slices.Clone(*f.Groups))
		for i := range *f.Groups {
			g := &(*f.Groups)[i]
			g.Allow = with(g.Allow, allowed)
		}
	}
	m.config = &f
	return true
}

func with(l *[]string, more []string) *[]string {
	if len(more) == 0 {
		return l
	}
	out := slices.Clone(model.List(l))
	for _, d := range more {
		if !slices.ContainsFunc(out, func(x string) bool { return domain(x) == d }) {
			out = append(out, d)
		}
	}
	return &out
}

// without takes the overrides out of what the filter has, so they do not end up
// in its settings a second time.
func (m *Manager) without(d document, have api.DnsFilter) document {
	m.mu.Lock()
	allowed := m.allowed
	m.mu.Unlock()
	strip := func(l []string, own *[]string) []string {
		return slices.DeleteFunc(slices.Clone(l), func(x string) bool {
			same := func(y string) bool { return domain(y) == domain(x) }
			return slices.ContainsFunc(allowed, same) && !slices.ContainsFunc(model.List(own), same)
		})
	}
	d.Allowlist = strip(d.Allowlist, have.Allow)
	d.Groups = slices.Clone(d.Groups)
	for i, g := range d.Groups {
		var own *[]string
		for _, x := range model.Items(have.Groups) {
			if x.Name == g.Name {
				own = x.Allow
			}
		}
		d.Groups[i].Allowlist = strip(g.Allowlist, own)
	}
	return d
}

// stopLines tell dnsmasq which domains it does not ask anybody about. An allowed
// domain below a blocked one goes the usual way.
func stopLines(stopped, allowed []string) string {
	text := ""
	for _, d := range stopped {
		text += "server=/" + d + "/\n"
	}
	for _, d := range allowed {
		if slices.ContainsFunc(stopped, func(s string) bool { return d != s && within(d, s) }) {
			text += "server=/" + d + "/#\n"
		}
	}
	return text
}

// Found is a list that has a domain.
type Found struct {
	List, Title, Category, Entry string
	Used                         bool
}

// Lookup finds the lists that have a domain, also those not in use that were
// downloaded. searched is how many lists there are.
func (m *Manager) Lookup(ctx context.Context, name string) (found []Found, searched int, err error) {
	var answer []struct {
		List  listState `json:"list"`
		Entry string    `json:"entry"`
	}
	if err := m.ask(ctx, http.MethodGet, "/filter-lists/lookup?name="+url.QueryEscape(name), nil, &answer); err != nil {
		return nil, 0, err
	}
	all, err := m.Lists(ctx)
	if err != nil {
		return nil, 0, err
	}
	searched = len(all.Lists)
	for _, c := range all.Categories {
		searched += len(c.Lists)
	}
	for _, a := range answer {
		f := Found{List: a.List.Name, Title: a.List.Name, Entry: strings.TrimSuffix(a.Entry, "."), Used: a.List.Enabled}
		if a.List.Category != nil {
			f.Category = *a.List.Category
			for _, c := range all.Categories {
				for _, l := range c.Lists {
					if c.Name == f.Category && (model.Str(l.Url) == a.List.URL || l.Title == a.List.Name) {
						f.List, f.Title, f.Used = l.Name, l.Title, l.Used
					}
				}
			}
		}
		found = append(found, f)
	}
	return found, searched, nil
}

// Overrides are the domains that overrides allow and block now.
func (m *Manager) Overrides() (allowed, blocked []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.allowed), slices.Clone(m.blocked)
}
