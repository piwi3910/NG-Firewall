package model

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Quarantine returns the settings of quarantine, or false when it is off.
func Quarantine(c Config) (api.Quarantine, bool) {
	if c.Quarantine == nil || !Bool(c.Quarantine.Enabled) {
		return api.Quarantine{}, false
	}
	return *c.Quarantine, true
}

// QuarantineInterfaces lists the interfaces whose devices can go into quarantine.
func QuarantineInterfaces(c Config) []string {
	q, _ := Quarantine(c)
	var out []string
	for _, z := range c.Zones {
		if slices.Contains(List(q.Zones), z.Name) {
			out = append(out, z.Interfaces...)
		}
	}
	return out
}

// QuarantineTime is how long a device stays there, unless a rule says otherwise.
func QuarantineTime(q api.Quarantine) time.Duration {
	if q.Minutes != nil {
		return time.Duration(*q.Minutes) * time.Minute
	}
	return time.Hour
}

// NoticePort is where isolated devices get the page that says so, with TCP, and
// answers to DNS queries, with UDP.
const NoticePort = 28068

// Severe reports whether an attack of severity got counts when least is asked for.
// Empty means major.
func Severe(got api.IpsSeverity, least string) bool {
	ranks := map[string]int{"critical": 3, "major": 2, "minor": 1}
	return ranks[string(got)] >= ranks[cmp.Or(least, "major")]
}

// ProtectsInfrastructure reports whether rules only alert for what the network
// depends on.
func ProtectsInfrastructure(q api.Quarantine) bool {
	return q.ProtectInfrastructure == nil || *q.ProtectInfrastructure
}

// InternalZones lists the zones that do not lead to the internet.
func InternalZones(c Config) []string {
	out, up := []string{}, UplinkZones(c)
	for _, z := range c.Zones {
		if !slices.Contains(up, z.Name) && len(z.Interfaces) > 0 {
			out = append(out, z.Name)
		}
	}
	return out
}

// StarterRules are the rules that quarantine begins with. Only what hardly has
// another explanation acts by itself. The rest asks or alerts, until somebody
// has seen what is usual in this network.
func StarterRules() []api.QuarantineRule {
	type triggers = []api.QuarantineTrigger
	rule := func(name, about string, action api.QuarantineAction, t ...api.QuarantineTrigger) api.QuarantineRule {
		return api.QuarantineRule{Name: name, Description: &about, Action: action, Triggers: triggers(t)}
	}
	honeypot := rule("honeypot", "Nobody has a reason to connect to a honeypot", api.QuarantineActionIsolate, api.QuarantineTriggerDecoy)
	honeypot.Escalate = Ptr(true)
	critical := rule("critical-attacks", "Outbound attacks of critical severity", api.QuarantineActionIsolate, api.QuarantineTriggerAttack)
	critical.Severity, critical.Escalate = Ptr(api.QuarantineRuleSeverityCritical), Ptr(true)
	malware := rule("malware", "Keeps malware from spreading inside while the user can go on", api.QuarantineActionRestrict, api.QuarantineTriggerMalware)
	malware.Escalate = Ptr(true)
	repeated := rule("repeated-attacks", "Three outbound attacks of major severity within 10 minutes", api.QuarantineActionIsolate, api.QuarantineTriggerAttack)
	repeated.Count, repeated.WithinMinutes, repeated.Approval = Ptr(3), Ptr(10), Ptr(true)
	threats := rule("threat-feeds", "Addresses on threat feeds are often shared, so this only alerts", api.QuarantineActionAlert, api.QuarantineTriggerThreat)
	threats.Count = Ptr(5)
	return []api.QuarantineRule{honeypot, critical, malware, repeated, threats,
		rule("suspicious-behaviour", "These have many harmless causes, so this only alerts", api.QuarantineActionAlert,
			api.QuarantineTriggerDns, api.QuarantineTriggerScan, api.QuarantineTriggerFlood, api.QuarantineTriggerVolume, api.QuarantineTriggerSignIn),
	}
}

// StartQuarantine prepares quarantine in next when somebody turned it on there
// without saying how: it chooses the internal zones and the starter rules. own
// is the device of who did it, so that nobody cuts themselves off. It also
// writes down who added new overrides.
func StartQuarantine(before Config, next *Config, by, own string, now time.Time) {
	for _, s := range SharedConfigs(*next) {
		if s.Config == nil {
			continue
		}
		var old Config
		for _, o := range SharedConfigs(before) {
			if o.Name == s.Name && o.Config != nil {
				old = *o.Config
			}
		}
		StartQuarantine(old, s.Config, by, "", now)
	}
	if next.Quarantine == nil {
		return
	}
	q := *next.Quarantine
	was, on := Quarantine(before)
	earlier := q.Reasons != nil || q.Severity != nil
	if Bool(q.Enabled) && !on && q.Rules == nil && !earlier {
		q.Rules = Ptr(StarterRules())
		if q.Notice == nil {
			q.Notice = Ptr(true)
		}
		if len(List(q.Zones)) == 0 {
			q.Zones = Ptr(InternalZones(*next))
		}
		if own != "" && len(List(q.Overrides)) == 0 {
			q.Overrides = &[]api.QuarantineOverride{{Name: "administrator", Devices: []string{own}, Action: api.QuarantineOverrideActionAlert,
				Reason: Ptr("Device that quarantine was turned on with")}}
		}
	}
	if before.Quarantine != nil {
		was = *before.Quarantine
	}
	if q.Overrides != nil && !now.IsZero() {
		known := map[string]bool{}
		for _, o := range List(was.Overrides) {
			known[o.Name], known[Str(o.Uuid)] = true, true
		}
		q.Overrides = Ptr(slices.Clone(*q.Overrides))
		for i := range *q.Overrides {
			if o := &(*q.Overrides)[i]; !known[o.Name] && (o.Uuid == nil || !known[*o.Uuid]) && o.Added == nil {
				o.Added = Ptr(now.UTC().Truncate(time.Second))
				if by != "" && Str(o.By) == "" {
					o.By = &by
				}
			}
		}
	}
	next.Quarantine = &q
}

// convertQuarantine turns the settings that quarantine had before it had rules
// into a rule and an override.
func convertQuarantine(c *Config) {
	if c.Quarantine == nil {
		return
	}
	q := *c.Quarantine
	old := q.Reasons != nil || q.Severity != nil || Bool(q.Enabled) && q.Rules == nil
	if !old && q.Exceptions == nil {
		return
	}
	if old {
		rules := slices.Clone(List(q.Rules))
		r := api.QuarantineRule{Action: api.QuarantineActionIsolate,
			Name: freeName("detections", "earlier", func(s string) bool {
				return slices.ContainsFunc(rules, func(r api.QuarantineRule) bool { return r.Name == s })
			})}
		for _, t := range List(q.Reasons) {
			r.Triggers = append(r.Triggers, api.QuarantineTrigger(t))
		}
		if len(r.Triggers) == 0 {
			r.Triggers = []api.QuarantineTrigger{api.QuarantineTriggerAttack}
		}
		if q.Severity != nil && *q.Severity != "" {
			r.Severity = Ptr(api.QuarantineRuleSeverity(*q.Severity))
		}
		q.Rules = Ptr(append(rules, r))
	}
	if l := List(q.Exceptions); len(l) > 0 {
		overrides := slices.Clone(List(q.Overrides))
		q.Overrides = Ptr(append(overrides, api.QuarantineOverride{Devices: l, Action: api.QuarantineOverrideActionExempt,
			Name: freeName("exceptions", "earlier", func(s string) bool {
				return slices.ContainsFunc(overrides, func(o api.QuarantineOverride) bool { return o.Name == s })
			})}))
	}
	q.Reasons, q.Severity, q.Exceptions = nil, nil, nil
	c.Quarantine = &q
}

// Unavailable lists the triggers of a rule that cannot happen now.
func Unavailable(c Config, r api.QuarantineRule) []api.QuarantineTrigger {
	out := []api.QuarantineTrigger{}
	for _, t := range r.Triggers {
		on := true
		switch t {
		case api.QuarantineTriggerAttack:
			on = c.Ips != nil && Bool(c.Ips.Enabled)
		case api.QuarantineTriggerThreat:
			_, on = Threats(c)
		case api.QuarantineTriggerMalware:
			on = c.Antivirus != nil && Bool(c.Antivirus.Enabled)
		case api.QuarantineTriggerDecoy:
			on = len(Decoys(c)) > 0
		case api.QuarantineTriggerDns:
			on = c.DnsFilter != nil && Bool(c.DnsFilter.Enabled)
		case api.QuarantineTriggerCountry, api.QuarantineTriggerVolume:
			on = Checks(c, api.BehaviourChecks(t))
		case api.QuarantineTriggerScan:
			on = Checks(c, api.BehaviourChecksScan) || slices.ContainsFunc(Guards(c), func(g Guarded) bool { return Int(g.Guard.Scans) > 0 })
		case api.QuarantineTriggerFlood:
			on = slices.ContainsFunc(Guards(c), func(g Guarded) bool { return Int(g.Guard.NewPerMinute)+Int(g.Guard.Open) > 0 })
		case api.QuarantineTriggerNewDevice:
			on = c.DeviceDetection == nil || !Bool(c.DeviceDetection.Disabled)
		}
		if !on {
			out = append(out, t)
		}
	}
	return out
}

func (v *checker) quarantine() {
	if v.c.Quarantine == nil {
		return
	}
	q := *v.c.Quarantine
	p := func(f ...string) []string { return append(at("quarantine"), f...) }
	known := byName(v.c.Addresses, func(a api.Address) string { return a.Name })
	zones := byName(v.c.Zones, func(z api.Zone) string { return z.Name })
	refs(v, zones, "zone", List(q.Zones), p("zones"))
	refs(v, known, "address object", List(q.Allow), p("allow"))
	people := byName(v.c.Users, func(u api.User) string { return u.Name })
	for _, g := range v.c.Groups {
		people[g.Name] = api.User{}
	}
	minutes := func(m *int, most int, path []string) {
		if m != nil && (*m < 1 || *m > most) {
			v.add(path, "Use 1 to %d minutes", most)
		}
	}
	minutes(q.Minutes, 525600, p("minutes"))
	if t := Str(q.NoticeText); len(t) > 500 || strings.ContainsFunc(t, unicode.IsControl) {
		v.add(p("noticeText"), "Use up to 500 characters on one line")
	}
	rules := keys(v, "quarantine", List(q.Rules), func(r api.QuarantineRule) string { return r.Name }, nameRE, nameRule)
	for _, r := range List(q.Rules) {
		p := func(f string) []string { return p("rules", r.Name, f) }
		if len(r.Triggers) == 0 {
			v.add(p("triggers"), "Choose at least one trigger")
		}
		for i, t := range r.Triggers {
			if !t.Valid() {
				v.add(p("triggers"), "%q is not a trigger", t)
			} else if slices.Contains(r.Triggers[:i], t) {
				v.add(p("triggers"), "%q is listed twice", t)
			}
		}
		if !r.Action.Valid() {
			v.add(p("action"), "Choose alert, restrict, isolate or disconnect")
		}
		if r.Severity != nil && *r.Severity != "" && !r.Severity.Valid() {
			v.add(p("severity"), "Choose critical, major or minor")
		}
		if Bool(r.Approval) && r.Action == api.QuarantineActionAlert {
			v.add(p("approval"), "An alert needs no approval")
		}
		for _, c := range List(r.Categories) {
			if strings.TrimSpace(c) == "" || len(c) > 100 || strings.ContainsFunc(c, unicode.IsControl) {
				v.add(p("categories"), "Use up to 100 characters on one line for a category")
			}
		}
		for _, z := range List(r.Zones) {
			if _, ok := zones[z]; ok && !slices.Contains(List(q.Zones), z) {
				v.add(p("zones"), "Add %s to the zones of quarantine first", z)
			}
		}
		refs(v, zones, "zone", List(r.Zones), p("zones"))
		refs(v, known, "address object", List(r.Devices), p("devices"))
		refs(v, people, "user or group", List(r.Users), p("users"))
		if r.Count != nil && (*r.Count < 1 || *r.Count > 10000) {
			v.add(p("count"), "Use 1 to 10000")
		}
		minutes(r.WithinMinutes, 1440, p("withinMinutes"))
		minutes(r.Minutes, 525600, p("minutes"))
	}
	keys(v, "quarantine", List(q.Overrides), func(o api.QuarantineOverride) string { return o.Name }, nameRE, nameRule)
	for _, o := range List(q.Overrides) {
		p := func(f string) []string { return p("overrides", o.Name, f) }
		if len(o.Devices) == 0 {
			v.add(p("devices"), "Add the devices")
		}
		for _, d := range o.Devices {
			if _, ok := known[d]; !ok && !namesDevice(d) {
				v.add(p("devices"), "%q is not an address object, an IP address, a network or a hardware address", d)
			}
		}
		if !o.Action.Valid() {
			v.add(p("action"), "Choose exempt or alert")
		}
		refs(v, rules, "quarantine rule", List(o.Rules), p("rules"))
		if t := Str(o.Reason); len(t) > 200 || strings.ContainsFunc(t, unicode.IsControl) {
			v.add(p("reason"), "Use up to 200 characters on one line")
		}
	}
	if Bool(q.Enabled) && len(List(q.Zones)) == 0 {
		v.add(p("zones"), "Choose the zones whose devices can go into quarantine")
	}
}

// namesDevice reports whether s is an IP address, a network or a hardware address.
func namesDevice(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return !strings.Contains(s, "%")
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	m, err := net.ParseMAC(s)
	return err == nil && len(m) == 6
}

// ShowsNotice reports whether isolated devices get a page that says so.
func ShowsNotice(c Config) bool {
	q, on := Quarantine(c)
	return on && Bool(q.Notice)
}
