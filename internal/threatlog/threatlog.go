// Package threatlog brings together the threats that all parts of the firewall found.
// It keeps nothing itself: a threat is another view of an entry in the log, or of a
// blocked question in the DNS filter.
package threatlog

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// DNSCategories are the categories of the DNS filter that are about security. The
// others, such as gambling, are a choice of the household or company.
var DNSCategories = []string{"malware", "phishing", "crypto-mining"}

// Who tells which address is inside, and what it is called.
type Who interface {
	// Local says whether an address is on this side of the firewall.
	Local(a netip.Addr) bool
	// Name gives the name and hardware address of a device, or nothing.
	Name(a netip.Addr) (name, mac string)
	// Country gives two letters, or nothing.
	Country(a netip.Addr) string
}

// Reader turns entries into threats.
type Reader struct {
	Who Who
	// Category names the category of a signature of intrusion prevention.
	Category func(signature string) string
	// Website tells whether the web filter calls a reason a security one.
	Website func(reason string) bool
}

func some(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func stopped(e api.Event) bool {
	return e.Action != nil && *e.Action != api.EventActionAllow && *e.Action != api.EventActionAlert
}

// about fills in who the two sides of traffic are.
func (r Reader) about(t *api.ThreatEvent, source, dest string) {
	from, err := netip.ParseAddr(source)
	to, err2 := netip.ParseAddr(dest)
	from, to = from.Unmap(), to.Unmap()
	near, far := netip.Addr{}, netip.Addr{}
	switch {
	case err == nil && r.Who.Local(from):
		near, t.Outward = from, model.Ptr(true)
		if err2 == nil {
			far = to
		}
	case err2 == nil && r.Who.Local(to):
		near = to
		if err == nil {
			far = from
		}
	case err == nil:
		far = from // to the firewall itself, or to what it publishes
	}
	if near.IsValid() {
		t.Device = some(near.String())
		name, _ := r.Who.Name(near)
		t.DeviceName = some(name)
	}
	if far.IsValid() {
		t.Remote, t.Country = some(far.String()), some(r.Who.Country(far))
	}
}

// first is an address at the beginning of s, as in "192.0.2.1: why" or 2001:db8::/64.
func first(s string) string {
	s, _, _ = strings.Cut(s, " ")
	s = strings.TrimSuffix(s, ":")
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return ""
}

// Read turns an entry of the log into a threat. ok is false for all other entries.
func (r Reader) Read(e api.Event) (t api.ThreatEvent, ok bool) {
	t = api.ThreatEvent{Id: "log-" + strconv.FormatInt(e.Id, 10), Event: &e.Id, Time: e.Time, Blocked: stopped(e), Severity: e.Severity, Policy: e.Policy, Domain: e.ServerName}
	if e.Protocol != nil {
		t.Port = e.Protocol
		if e.DestinationPort != nil {
			t.Port = some(fmt.Sprintf("%s %d", *e.Protocol, *e.DestinationPort))
		}
	}
	source, dest := model.Str(e.Source), model.Str(e.Destination)
	switch e.Kind {
	case api.EventKindIps:
		id := model.Str(e.SignatureId)
		t.Source, t.Title, t.Signature = api.ThreatOriginIps, cmp.Or(model.Str(e.Signature), "Signature "+id), e.SignatureId
		if t.Category = some(r.Category(id)); t.Category == nil {
			t.Category = e.Category
		}
	case api.EventKindThreat:
		t.Source, t.List, t.Blocked = api.ThreatOriginReputation, e.List, e.Action == nil || stopped(e)
		t.Title = "Address on the list " + model.Str(e.List)
		if model.Str(e.List) == model.ThreatOverrides {
			t.Title = "Address that you block"
		}
	case api.EventKindMalware:
		t.Source, t.Title = api.ThreatOriginMalware, cmp.Or(model.Str(e.Signature), "Malware")
	case api.EventKindWeb:
		t.Source, t.Title, t.Category = api.ThreatOriginWaf, cmp.Or(model.Str(e.Signature), "Suspicious request"), e.Category
		if e.Service != nil {
			t.Domain = cmp.Or(t.Domain, e.Service)
		}
	case api.EventKindPolicy:
		switch {
		case e.Limit != nil:
			t.Source, t.Blocked = api.ThreatOriginFlood, true
			t.Title = map[api.EventLimit]string{api.EventLimitNew: "Too many new connections", api.EventLimitOpen: "Too many open connections", api.EventLimitScan: "Port scan"}[*e.Limit]
		case e.WebFilter != nil && t.Blocked && r.Website(model.Str(e.Category)):
			t.Source, t.Category = api.ThreatOriginWebFilter, e.Category
			t.Title = cmp.Or(model.Str(e.ServerName), *e.Category)
		default:
			return t, false
		}
	case api.EventKindSystem:
		text := model.Str(e.Text)
		switch kind := model.Str(e.Event); {
		case kind == "sender-blocked":
			t.Source, t.Blocked = api.ThreatOriginBlocklist, true
		case kind == "quarantine":
			t.Source, t.Blocked = api.ThreatOriginQuarantine, true
		case kind == "attack" && strings.Contains(text, "to the decoy"):
			t.Source = api.ThreatOriginHoneypot
		default:
			return t, false
		}
		t.Title = text
		source = cmp.Or(source, first(model.Str(e.Name)), first(text))
	default:
		return t, false
	}
	if r.about(&t, source, dest); t.DeviceName == nil && t.Device != nil {
		t.DeviceName = e.DeviceName
	}
	return t, true
}

// Question turns a question that the DNS filter blocked into a threat.
func (r Reader) Question(q api.DnsQuestion) (api.ThreatEvent, bool) {
	c := model.Str(q.Category)
	if q.Result != api.DnsResultBlocked || !slices.Contains(DNSCategories, c) {
		return api.ThreatEvent{}, false
	}
	t := api.ThreatEvent{Id: fmt.Sprintf("dns-%d-%s-%s-%s", q.Time.UnixNano(), q.Device, q.Name, q.Type), Time: q.Time, Source: api.ThreatOriginDns, Blocked: true, Title: q.Name, Category: &c, Domain: &q.Name, List: q.By}
	r.about(&t, q.Device, "")
	if t.DeviceName == nil {
		t.DeviceName = q.DeviceName
	}
	return t, true
}

// Filter says which threats to show.
type Filter struct {
	Source       api.ThreatOrigin
	Device       string // address, hardware address or name
	Search       string
	Blocked      *bool
	Since, Until time.Time
}

// Fits reports whether f shows t.
func (r Reader) Fits(f Filter, t api.ThreatEvent) bool {
	if f.Source != "" && t.Source != f.Source || f.Blocked != nil && t.Blocked != *f.Blocked || t.Time.Before(f.Since) || !f.Until.IsZero() && !t.Time.Before(f.Until) {
		return false
	}
	if f.Device != "" {
		a := model.Str(t.Device)
		if !strings.EqualFold(f.Device, a) && !strings.EqualFold(f.Device, model.Str(t.DeviceName)) {
			addr, err := netip.ParseAddr(a)
			if err != nil {
				return false
			}
			if _, mac := r.Who.Name(addr); mac == "" || !strings.EqualFold(f.Device, mac) {
				return false
			}
		}
	}
	if f.Search == "" {
		return true
	}
	state := "detected"
	if t.Blocked {
		state = "blocked"
	}
	severity := ""
	if t.Severity != nil {
		severity = string(*t.Severity)
	}
	text := strings.ToLower(strings.Join([]string{string(t.Source), state, t.Title, severity, model.Str(t.Category), model.Str(t.Signature), model.Str(t.List), model.Str(t.Domain),
		model.Str(t.Device), model.Str(t.DeviceName), model.Str(t.Remote), model.Str(t.Country), model.Str(t.Policy), model.Str(t.Port)}, "\n"))
	for _, w := range strings.Fields(strings.ToLower(f.Search)) {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

const tops = 10

// counter counts threats by something they have in common.
type counter struct {
	order []string
	by    map[string]*api.ThreatCount
}

func (c *counter) add(value, label string, blocked bool) {
	if value == "" {
		return
	}
	n := c.by[value]
	if n == nil {
		n = &api.ThreatCount{Value: value}
		if c.by == nil {
			c.by = map[string]*api.ThreatCount{}
		}
		c.by[value] = n
		c.order = append(c.order, value)
	}
	if n.Label == nil {
		n.Label = some(label)
	}
	if n.Total++; blocked {
		n.Blocked++
	}
}

func (c *counter) top(most int) []api.ThreatCount {
	out := []api.ThreatCount{}
	for _, v := range c.order {
		out = append(out, *c.by[v])
	}
	slices.SortStableFunc(out, func(a, b api.ThreatCount) int {
		return cmp.Or(cmp.Compare(b.Total, a.Total), cmp.Compare(a.Value, b.Value))
	})
	return out[:min(len(out), most)]
}

// Summary counts threats between two times. The hours without any are there too.
func Summary(list []api.ThreatEvent, since, now time.Time) api.ThreatSummary {
	out := api.ThreatSummary{Since: since.UTC(), Hours: []api.ThreatCount{}}
	var sources, devices, countries, threats counter
	start := since.UTC().Truncate(time.Hour)
	for t := start; !t.After(now); t = t.Add(time.Hour) {
		out.Hours = append(out.Hours, api.ThreatCount{Value: t.Format(time.RFC3339)})
	}
	for _, t := range list {
		if t.Time.Before(since) {
			continue
		}
		out.Total++
		if t.Blocked {
			out.Blocked++
		}
		if i := int(t.Time.Sub(start) / time.Hour); i < len(out.Hours) {
			if out.Hours[i].Total++; t.Blocked {
				out.Hours[i].Blocked++
			}
		}
		sources.add(string(t.Source), "", t.Blocked)
		devices.add(model.Str(t.Device), model.Str(t.DeviceName), t.Blocked)
		countries.add(model.Str(t.Country), "", t.Blocked)
		threats.add(t.Title, "", t.Blocked)
	}
	out.Sources, out.Devices, out.Countries, out.Threats = sources.top(len(sources.order)), devices.top(tops), countries.top(tops), threats.top(tops)
	return out
}
