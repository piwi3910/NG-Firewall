package quarantine

import (
	"cmp"
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	keepSeen = 7 * 24 * time.Hour
	maxSeen  = 5000
	saveSeen = 10 * time.Minute
	// Detections of one kind within this time are one entry with a count.
	together = time.Minute
	// A duration that grows ends here.
	longest = 7 * 24 * time.Hour
)

// Sighting is something that a device inside did, whether a rule is about it or
// not. They show what rules would have done before somebody turns them on.
type Sighting struct {
	Time      time.Time       `json:"time"` // the last of them
	Count     int             `json:"count"`
	ID        string          `json:"id"`
	MAC       string          `json:"mac,omitempty"`
	Addr      netip.Addr      `json:"addr"`
	Also      []netip.Addr    `json:"also,omitempty"` // its other addresses
	Interface string          `json:"interface"`
	Reason    string          `json:"reason"`
	Severity  api.IpsSeverity `json:"severity,omitempty"`
	Category  string          `json:"category,omitempty"`
	User      string          `json:"user,omitempty"`
	Groups    []string        `json:"groups,omitempty"`
	Text      string          `json:"text"`
}

func (s Sighting) all() []netip.Addr { return append([]netip.Addr{s.Addr}, s.Also...) }

// Protected is equipment that the network depends on.
type Protected struct {
	Addr netip.Addr // or
	MAC  string
	Name string
	Role string // such as DNS server
}

// record adds s and returns everything that this device did lately, s included.
func (m *Manager) record(s Sighting) []Sighting {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sightings = slices.DeleteFunc(m.sightings, func(x Sighting) bool { return s.Time.Sub(x.Time) >= keepSeen })
	same := false
	for i := len(m.sightings) - 1; i >= 0 && s.Time.Sub(m.sightings[i].Time) < together; i-- {
		x := &m.sightings[i]
		if x.ID == s.ID && x.Reason == s.Reason && x.Severity == s.Severity && x.Category == s.Category {
			s.Count += x.Count
			m.sightings = slices.Delete(m.sightings, i, i+1)
			same = true
			break
		}
	}
	if !same && len(m.sightings) >= maxSeen {
		m.sightings = slices.Delete(m.sightings, 0, len(m.sightings)-maxSeen+1)
	}
	m.sightings = append(m.sightings, s)
	m.unsaved = true
	return of(m.sightings, s.ID)
}

func of(all []Sighting, id string) []Sighting {
	var out []Sighting
	for _, x := range all {
		if x.ID == id {
			out = append(out, x)
		}
	}
	return out
}

func (m *Manager) loadSightings() {
	var s seenBefore
	if err := store.ReadJSON(m.seenFile, &s); err == nil && !s.Since.IsZero() {
		m.since, m.sightings = s.Since, s.Seen
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("earlier detections are forgotten", "error", err)
	}
}

// seenBefore is what the file has.
type seenBefore struct {
	Since time.Time  `json:"since"`
	Seen  []Sighting `json:"seen"`
}

// saveSightings writes them down now and then, and with last in any case.
func (m *Manager) saveSightings(last bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.unsaved || !last && time.Since(m.saved) < saveSeen {
		return
	}
	m.unsaved, m.saved = false, time.Now()
	if err := store.WriteJSON(m.seenFile, seenBefore{m.since, m.sightings}); err != nil {
		slog.Error("detections are only kept until the next restart", "error", err)
	}
}

// group is who an address object, or something typed in its place, stands for.
type group struct {
	ranges []ipset.Range
	macs   []string
}

func (g group) has(mac string, as []netip.Addr) bool {
	return mac != "" && slices.ContainsFunc(g.macs, func(x string) bool { return strings.EqualFold(x, mac) }) ||
		slices.ContainsFunc(as, func(a netip.Addr) bool { return ipset.Contains(g.ranges, a) })
}

// rulebook is what a configuration says about devices.
type rulebook struct {
	c         model.Config
	q         api.Quarantine
	zones     map[string]string // by interface
	groups    map[string]group
	protected []Protected
}

func (m *Manager) rulebook(c model.Config) *rulebook {
	b := &rulebook{c: c, zones: map[string]string{}, groups: map[string]group{}}
	if c.Quarantine != nil {
		b.q = *c.Quarantine
	}
	for _, z := range c.Zones {
		if slices.Contains(model.List(b.q.Zones), z.Name) {
			for _, i := range z.Interfaces {
				b.zones[i] = z.Name
			}
		}
	}
	var contents objects.Contents
	add := func(names []string) {
		for _, n := range names {
			if _, ok := b.groups[n]; ok {
				continue
			}
			if p, err := netip.ParsePrefix(n); err == nil {
				b.groups[n] = group{ranges: ipset.Merge([]ipset.Range{ipset.FromPrefix(p)})}
			} else if a, err := netip.ParseAddr(n); err == nil {
				b.groups[n] = group{ranges: []ipset.Range{{From: a, To: a}}}
			} else if mac := hardware(n); mac != "" {
				b.groups[n] = group{macs: []string{mac}}
			} else {
				if contents == nil {
					contents = m.Contents(c)
				}
				b.groups[n] = group{ranges: contents[n], macs: objects.MACs(c, n)}
			}
		}
	}
	for _, r := range model.List(b.q.Rules) {
		add(model.List(r.Devices))
	}
	for _, o := range model.List(b.q.Overrides) {
		add(o.Devices)
	}
	if m.Infrastructure != nil && model.ProtectsInfrastructure(b.q) {
		b.protected = m.Infrastructure(c)
	}
	return b
}

func (b *rulebook) any(names []string, mac string, as []netip.Addr) bool {
	return slices.ContainsFunc(names, func(n string) bool { return b.groups[n].has(mac, as) })
}

// role tells what a device does for the network, if it must go on.
func (b *rulebook) role(mac string, as []netip.Addr) string {
	for _, p := range b.protected {
		if p.MAC != "" && strings.EqualFold(p.MAC, mac) || p.Addr.IsValid() && slices.Contains(as, p.Addr) {
			return p.Role
		}
	}
	return ""
}

// override finds the one that holds for a device and a rule. Exempt wins. Rule
// is empty for what a person does, which only overrides for all rules touch.
func (b *rulebook) override(mac string, as []netip.Addr, rule string, now time.Time) (found api.QuarantineOverride, ok bool) {
	for _, o := range model.List(b.q.Overrides) {
		if model.Bool(o.Disabled) || o.Until != nil && !now.Before(*o.Until) ||
			len(model.List(o.Rules)) > 0 && !slices.Contains(model.List(o.Rules), rule) || !b.any(o.Devices, mac, as) {
			continue
		}
		if !ok || o.Action == api.QuarantineOverrideActionExempt {
			found, ok = o, true
		}
	}
	return found, ok
}

func (b *rulebook) matches(r api.QuarantineRule, s Sighting) bool {
	zone, in := b.zones[s.Interface]
	if model.Bool(r.Disabled) || !in || !slices.Contains(r.Triggers, api.QuarantineTrigger(s.Reason)) {
		return false
	}
	if s.Reason == Attack {
		least := ""
		if r.Severity != nil {
			least = string(*r.Severity)
		}
		if !model.Severe(s.Severity, least) {
			return false
		}
		if l := model.List(r.Categories); len(l) > 0 && !slices.ContainsFunc(l, func(c string) bool {
			return strings.Contains(strings.ToLower(s.Category), strings.ToLower(strings.TrimSpace(c)))
		}) {
			return false
		}
	}
	zones, devices, users := model.List(r.Zones), model.List(r.Devices), model.List(r.Users)
	return (len(zones) == 0 || slices.Contains(zones, zone)) &&
		(len(devices) == 0 || b.any(devices, s.MAC, s.all())) &&
		(len(users) == 0 || s.User != "" && identity.Matches(b.c, users, s.User, s.Groups))
}

// verdict is what a rule wants for a device.
type verdict struct {
	rule   api.QuarantineRule
	action api.QuarantineAction
	// limited says why it is only an alert although the rule does more.
	limited string
	count   int
}

// judge returns the first rule that is about s and has seen enough. lately has
// what this device did, with s.
func (b *rulebook) judge(s Sighting, lately []Sighting) (verdict, bool) {
	as := s.all()
	for _, r := range model.List(b.q.Rules) {
		if !b.matches(r, s) {
			continue
		}
		o, over := b.override(s.MAC, as, r.Name, s.Time)
		if over && o.Action == api.QuarantineOverrideActionExempt {
			continue
		}
		v := verdict{rule: r, action: r.Action}
		within := time.Duration(cmp.Or(model.Int(r.WithinMinutes), 60)) * time.Minute
		for _, x := range lately {
			if !x.Time.After(s.Time) && s.Time.Sub(x.Time) < within && b.matches(r, x) {
				v.count += x.Count
			}
		}
		if v.count < max(1, model.Int(r.Count)) {
			continue
		}
		if r.Action != api.QuarantineActionAlert {
			if role := b.role(s.MAC, as); over {
				v.action, v.limited = api.QuarantineActionAlert, "override "+o.Name
			} else if role != "" {
				v.action, v.limited = api.QuarantineActionAlert, role
			}
		}
		return v, true
	}
	return verdict{}, false
}

// duration is how long r keeps a device that was there n times before.
func duration(q api.Quarantine, r api.QuarantineRule, n int) time.Duration {
	long := model.QuarantineTime(q)
	if r.Minutes != nil {
		long = time.Duration(*r.Minutes) * time.Minute
	}
	if !model.Bool(r.Escalate) || long >= longest {
		return long
	}
	for ; n > 0 && long < longest; n-- {
		long *= 2
	}
	return min(long, longest)
}

// Preview plays what was seen in the last days through the rules of c.
func (m *Manager) Preview(c model.Config) api.QuarantinePreview {
	b := m.rulebook(c)
	m.mu.Lock()
	all := slices.Clone(m.sightings)
	out := api.QuarantinePreview{Since: m.since, Devices: []api.QuarantinePreviewDevice{}}
	m.mu.Unlock()
	out.Rules = m.ruleStatus(b)
	slices.SortStableFunc(all, func(x, y Sighting) int { return x.Time.Compare(y.Time) })
	if from := time.Now().Add(-keepSeen); out.Since.Before(from) {
		out.Since = from.UTC()
	}
	at, until := map[string]int{}, map[string]time.Time{}
	lately := map[string][]Sighting{}
	for _, s := range all {
		if _, in := b.zones[s.Interface]; !in {
			continue
		}
		out.Detections += s.Count
		lately[s.ID] = append(lately[s.ID], s)
		v, ok := b.judge(s, lately[s.ID])
		if !ok {
			continue
		}
		key := s.ID + " " + v.rule.Name
		i, known := at[key]
		if !known {
			i = len(out.Devices)
			at[key] = i
			x := api.QuarantinePreviewDevice{Device: s.ID, Rule: v.rule.Name, Action: v.action, First: s.Time,
				Approval: model.Bool(v.rule.Approval) && v.action != api.QuarantineActionAlert}
			if v.limited != "" {
				x.LimitedBy = &v.limited
			}
			out.Devices = append(out.Devices, x)
		}
		x := &out.Devices[i]
		x.Address, x.Reason, x.Text = s.Addr.String(), s.Reason, s.Text
		if !s.Time.Before(until[key]) {
			x.Times++
		}
		until[key] = s.Time.Add(duration(b.q, v.rule, 0))
	}
	// Who is cut off comes first.
	order := []api.QuarantineAction{api.QuarantineActionDisconnect, api.QuarantineActionIsolate, api.QuarantineActionRestrict, api.QuarantineActionAlert}
	slices.SortStableFunc(out.Devices, func(x, y api.QuarantinePreviewDevice) int {
		return cmp.Compare(slices.Index(order, x.Action), slices.Index(order, y.Action))
	})
	return out
}

// ruleStatus counts what each rule was about.
func (m *Manager) ruleStatus(b *rulebook) []api.QuarantineRuleStatus {
	m.mu.Lock()
	all := slices.Clone(m.sightings)
	m.mu.Unlock()
	out := []api.QuarantineRuleStatus{}
	for _, r := range model.List(b.q.Rules) {
		x := api.QuarantineRuleStatus{Name: r.Name, Unavailable: model.Unavailable(b.c, r)}
		who := map[string]bool{}
		for _, s := range all {
			if b.matches(r, s) {
				x.Matches += s.Count
				who[s.ID] = true
				if x.Last == nil || s.Time.After(*x.Last) {
					x.Last = model.Ptr(s.Time)
				}
			}
		}
		x.Devices = len(who)
		out = append(out, x)
	}
	return out
}
