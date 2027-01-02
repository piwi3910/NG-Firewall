package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

// fromLog marks the policies that were made here. More of the same go into
// one of them, so a list of forbidden websites is one policy.
const fromLog = "Made from the log"

var notName = regexp.MustCompile(`[^A-Za-z0-9]+`)

// newName makes a name for an entry that is not taken.
func newName(text string, taken func(string) bool) string {
	const most = 31
	s := strings.Trim(notName.ReplaceAllString(text, "-"), "-")
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		s = "x-" + s
	}
	s = strings.TrimRight(s[:min(len(s), most)], "-")
	for i, base := 2, s; taken(s); i++ {
		end := "-" + strconv.Itoa(i)
		s = strings.TrimRight(base[:min(len(base), most-len(end))], "-") + end
	}
	return s
}

func named[T any](l []T, name func(T) string) func(string) bool {
	return func(s string) bool {
		return slices.ContainsFunc(l, func(x T) bool { return strings.EqualFold(name(x), s) })
	}
}

// ruleMaker turns traffic into a policy.
type ruleMaker struct {
	rule api.TrafficRule
	// called is the name that the device has on the network.
	called string
	// local tells that the address of the device is on this side.
	local bool

	policy string
	made   bool
}

func wrong(path, text string, args ...any) error {
	return fail(http.StatusUnprocessableEntity, path+": "+text, args...)
}

func (m *ruleMaker) change(c *model.Config) error {
	r := m.rule
	device, user, site, app, port, address := model.Str(r.Device), model.Str(r.User), strings.ToLower(model.Str(r.Site)), model.Str(r.App), model.Str(r.Port), model.Str(r.Address)
	isZone := named(c.Zones, func(z api.Zone) string { return z.Name })
	if !isZone(r.From) || !isZone(r.To) && r.To != model.Firewall {
		return wrong("zones", "Choose zones that exist")
	}
	if !r.Action.Valid() {
		return wrong("action", "Choose allow or block")
	}
	trapped := model.Bool(r.Honeypot)
	if trapped && (device != "" || user != "" || model.Bool(r.Incoming)) {
		return wrong("honeypot", "Choose either the senders of the honeypot or one device or user, as the one who connects")
	}
	if device+user+site+app+port+address == "" && !trapped {
		return wrong("rule", "Say which traffic it is about")
	}
	if site != "" && app != "" {
		return wrong("app", "Choose either the website or the app")
	}
	if a, err := netip.ParseAddr(site); err == nil {
		if address != "" && address != a.String() {
			return wrong("address", "Choose one address")
		}
		site, address = "", a.String()
	}
	p := api.Policy{From: r.From, To: r.To, Action: api.PolicyActionAllow, Log: model.Ptr(true), Description: model.Ptr(fromLog)}
	verb := "allow"
	if r.Action == api.TrafficRuleActionBlock {
		// Browsers show at once that it is refused, and do not wait.
		p.Action, verb = api.PolicyActionReject, "block"
	}
	title := []string{verb}

	near, far := &p.Sources, &p.Destinations
	if model.Bool(r.Incoming) {
		near, far = far, near
	}
	if device != "" {
		o, err := m.device(c, device)
		if err != nil {
			return err
		}
		*near = &[]string{o}
		title = append(title, o)
	}
	if trapped {
		o := honeypotObject(c)
		*near = &[]string{o}
		title = append(title, o)
	}
	if user != "" {
		if model.Bool(r.Incoming) {
			return wrong("user", "A policy can only choose the user who connects")
		}
		p.Users = &[]string{user}
		title = append(title, user)
	}
	if site != "" {
		a, err := siteApp(c, site)
		if err != nil {
			return err
		}
		p.Apps = &[]string{a}
		title = append(title, site)
	}
	if app != "" {
		if _, err := apps.New(model.OwnApps(*c)).Match([]string{app}); err != nil {
			return wrong("app", "There is no app or category %q", app)
		}
		p.Apps = &[]string{app}
		title = append(title, app)
	}
	if port != "" {
		o, err := serviceFor(c, port)
		if err != nil {
			return err
		}
		p.Services = &[]string{o}
		title = append(title, o)
	}
	if address != "" {
		a, err := netip.ParseAddr(address)
		if err != nil {
			return wrong("address", "%q is not an address", address)
		}
		o := staticAddress(c, a)
		*far = &[]string{o}
		title = append(title, o)
	}
	m.put(c, p, strings.Join(title, "-"))
	return nil
}

func same(a, b *[]string) bool { return slices.Equal(model.List(a), model.List(b)) }

// put adds the policy where it decides, or adds its app to an earlier one.
func (m *ruleMaker) put(c *model.Config, p api.Policy, title string) {
	at := len(c.Policies)
	for i, q := range c.Policies {
		if q.From != p.From || q.To != p.To || model.Bool(q.Disabled) {
			continue
		}
		if q.Action == api.PolicyActionContinue {
			continue // it only logs, and should see this traffic too
		}
		at = min(at, i)
		if q.Action != p.Action {
			break // nothing below comes first
		}
		if model.Str(q.Description) != fromLog || !same(q.Sources, p.Sources) || !same(q.Destinations, p.Destinations) || !same(q.Users, p.Users) || !same(q.Services, p.Services) || len(model.List(q.Tags)) > 0 || len(model.List(q.During)) > 0 || model.HasParts(q) {
			continue
		}
		have, more := model.List(q.Apps), model.List(p.Apps)
		if (len(have) == 0) != (len(more) == 0) {
			continue
		}
		for _, a := range more {
			if !slices.Contains(have, a) {
				have = append(slices.Clone(have), a)
			}
		}
		if len(have) > 0 {
			c.Policies[i].Apps = &have
		}
		m.policy, m.made = q.Name, false
		return
	}
	if p.Action == api.PolicyActionAllow {
		// What gets a rule of its own must not lose the look for attacks.
		for _, q := range c.Policies[at:] {
			if q.From == p.From && q.To == p.To && q.Action == p.Action && !model.Bool(q.Disabled) && q.Ips != nil {
				p.Ips = q.Ips
				break
			}
		}
	}
	p.Name = newName(title, named(c.Policies, func(q api.Policy) string { return q.Name }))
	c.Policies = slices.Insert(slices.Clone(c.Policies), at, p)
	m.policy, m.made = p.Name, true
}

// device finds or makes the address object that follows a device.
func (m *ruleMaker) device(c *model.Config, id string) (string, error) {
	x := api.Device{}
	mac, err := net.ParseMAC(id)
	var is func(api.Device) bool
	if err == nil {
		id = mac.String()
		x.Macs = &[]string{id}
		is = func(d api.Device) bool {
			return slices.ContainsFunc(model.List(d.Macs), func(s string) bool { h, err := net.ParseMAC(s); return err == nil && h.String() == id })
		}
	} else {
		a, err := netip.ParseAddr(id)
		if err != nil {
			return "", wrong("device", "%q is not the address of a device", id)
		}
		if !m.local {
			return staticAddress(c, a), nil
		}
		id = a.Unmap().String()
		x.Addresses = &[]string{id}
		is = func(d api.Device) bool { return slices.Contains(model.List(d.Addresses), id) }
	}
	i := slices.IndexFunc(c.Devices, is)
	if i < 0 {
		name := m.called
		if name == "" {
			name = "device-" + id
		}
		x.Name = newName(name, named(c.Devices, func(d api.Device) string { return d.Name }))
		c.Devices = append(slices.Clone(c.Devices), x)
		i = len(c.Devices) - 1
	}
	name := c.Devices[i].Name
	for _, a := range c.Addresses {
		if a.Type == api.AddressTypeDevice && slices.Equal(model.List(a.Devices), []string{name}) {
			return a.Name, nil
		}
	}
	return addAddress(c, name, api.Address{Type: api.AddressTypeDevice, Devices: &[]string{name}}), nil
}

func addAddress(c *model.Config, title string, a api.Address) string {
	a.Name = newName(title, named(c.Addresses, func(a api.Address) string { return a.Name }))
	c.Addresses = append(slices.Clone(c.Addresses), a)
	return a.Name
}

// honeypotObject finds or makes the address object with the senders that
// connected to the honeypot.
func honeypotObject(c *model.Config) string {
	for _, x := range c.Addresses {
		if x.Type == api.AddressTypeHoneypot {
			return x.Name
		}
	}
	return addAddress(c, "honeypot-senders", api.Address{Type: api.AddressTypeHoneypot})
}

func staticAddress(c *model.Config, a netip.Addr) string {
	v := a.Unmap().String()
	for _, x := range c.Addresses {
		if x.Type == api.AddressTypeStatic && slices.Equal(model.List(x.Values), []string{v}) {
			return x.Name
		}
	}
	return addAddress(c, "host-"+v, api.Address{Type: api.AddressTypeStatic, Values: &[]string{v}})
}

// serviceFor finds or makes the service with one port, such as tcp 443.
func serviceFor(c *model.Config, port string) (string, error) {
	protocol, number, _ := strings.Cut(strings.ToLower(strings.TrimSpace(port)), " ")
	n, err := strconv.Atoi(number)
	if protocol != "tcp" && protocol != "udp" || err != nil || n < 1 || n > 65535 {
		return "", wrong("port", "Write it like tcp 443")
	}
	number = strconv.Itoa(n)
	is := func(x api.Service) bool {
		return string(x.Protocol) == protocol && slices.Equal(model.List(x.Ports), []string{number})
	}
	for _, x := range c.Services {
		if is(x) {
			return x.Name, nil
		}
	}
	own := named(c.Services, func(x api.Service) string { return x.Name })
	for _, k := range model.KnownServices() {
		if is(k.Service) && !own(k.Name) {
			return k.Name, nil
		}
	}
	x := api.Service{Protocol: api.ServiceProtocol(protocol), Ports: &[]string{number}}
	x.Name = newName(protocol+"-"+number, func(s string) bool {
		return own(s) || slices.ContainsFunc(model.KnownServices(), func(k model.KnownService) bool { return k.Name == s })
	})
	c.Services = append(slices.Clone(c.Services), x)
	return x.Name, nil
}

// siteApp finds or makes the app that stands for a website.
func siteApp(c *model.Config, site string) (string, error) {
	site = strings.TrimPrefix(site, "*.")
	own := model.List(c.Apps)
	for _, a := range own {
		if len(a.Domains) == 1 && strings.EqualFold(a.Domains[0], site) {
			return a.Name, nil
		}
	}
	catalog := apps.New(model.OwnApps(*c))
	name := newName(site, func(s string) bool {
		_, err := catalog.Match([]string{s})
		return err == nil
	})
	// An own app wins over the one that the website belonged to, so policies
	// that name the old one need the new one too.
	was, known := catalog.ByHost(site)
	if !known {
		was.Name, was.Category = "web", "general"
	}
	extend := func(policies []api.Policy) []api.Policy {
		policies = slices.Clone(policies)
		for i, p := range policies {
			l := model.List(p.Apps)
			if slices.Contains(l, was.Name) || was.Category != "" && slices.Contains(l, was.Category) {
				l = append(slices.Clone(l), name)
				policies[i].Apps = &l
			}
		}
		return policies
	}
	c.Policies = extend(c.Policies)
	if len(model.List(c.RuleSets)) > 0 {
		sets := slices.Clone(*c.RuleSets)
		for i := range sets {
			sets[i].Policies = extend(sets[i].Policies)
		}
		c.RuleSets = &sets
	}
	l := append(slices.Clone(own), api.App{Name: name, Domains: []string{site}, Description: model.Ptr(site)})
	c.Apps = &l
	return name, nil
}

func (s *Server) RuleFromTraffic(ctx context.Context, r api.RuleFromTrafficRequestObject) (api.RuleFromTrafficResponseObject, error) {
	b := *r.Body
	c := s.engine.Effective()
	who := s.look(ctx, c)
	m := &ruleMaker{rule: b, local: true}
	if d := model.Str(b.Device); d != "" {
		m.called = s.Reports.store.NameOf(strings.ToLower(d))
		if a, err := netip.ParseAddr(d); err == nil {
			m.local = who.local(a.Unmap())
			name, mac := who.name(a.Unmap().String())
			m.called = name
			if mac != "" && m.local {
				m.rule.Device = &mac // it stays the same when the address changes
			}
		}
	}
	var out api.TrafficRuleResult
	if !model.Bool(b.Apply) {
		if _, err := s.editDraft(ctx, m.change); err != nil {
			return nil, err
		}
		out.Policy, out.Made = m.policy, m.made
		return api.RuleFromTraffic200JSONResponse(out), nil
	}
	// The draft gets the same change after the running configuration, and its
	// policy can have another name there.
	first := *m
	run := false
	change := func(c *model.Config) error {
		if run {
			again := first
			return again.change(c)
		}
		run = true
		return m.change(c)
	}
	what := "Rule from the log"
	v, err := s.engine.Change(ctx, from(ctx).Name, what, 0, guarded(guarded(change, watch(ctx)), s.managed))
	if err != nil && !errors.Is(err, engine.ErrNoChanges) {
		return nil, err
	}
	out.Policy, out.Made = m.policy, m.made
	if err == nil {
		out.Version = &v.Version
	}
	if b.Action == api.TrafficRuleActionBlock {
		n, err := s.end(context.WithoutCancel(ctx), who, m.rule)
		if err != nil {
			slog.Error("connections that a new rule blocks may still be open", "error", err)
			out.Note = model.Ptr("Connections that are open already may go on until they end by themselves")
		} else if !model.Reports(c) {
			out.Note = model.Ptr("Without reporting, the firewall does not know all open connections. Some may go on until they end by themselves")
		}
		out.Ended = &n
	}
	return api.RuleFromTraffic200JSONResponse(out), nil
}

// end stops the open connections that a rule is about.
func (s *Server) end(ctx context.Context, d *directory, r api.TrafficRule) (int, error) {
	if s.Cut == nil {
		return 0, nil
	}
	c := s.engine.Effective()
	kind := categories(c)
	var trapped []netip.Addr
	if model.Bool(r.Honeypot) && s.Honeypot != nil {
		for _, a := range c.Addresses {
			if a.Type == api.AddressTypeHoneypot {
				trapped = s.Honeypot.Senders(ctx, model.HitTime(a))
				break
			}
		}
	}
	l, err := s.Cut(ctx, func(t diag.Tracked) bool {
		if model.Bool(r.Honeypot) && !slices.Contains(trapped, t.Source.Unmap()) {
			return false
		}
		a := s.Traffic.About(traffic.Conn{Protocol: t.Protocol, Source: t.Source.String(), Dest: t.Dest.String(), SrcPort: t.SrcPort, DstPort: t.DstPort})
		return s.Reports.matches(d, r, t, a, kind)
	})
	if err == nil && model.Reports(s.engine.View()) && len(l) > 0 {
		err = s.Refuse(ctx, l)
	}
	return len(l), err
}

func (r *Reports) matches(d *directory, w api.TrafficRule, t diag.Tracked, a traffic.Ownership, kind func(string) string) bool {
	open := *d
	open.noSites = false // the rule has to find them
	p := r.parties(&open, t.Source, t.Dest, a.Host)
	if p.backwards != model.Bool(w.Incoming) && model.Str(w.Device) != "" {
		return false
	}
	if a.In != "" && d.zones[a.In] != w.From || a.Out != "" && d.zones[a.Out] != w.To {
		return false
	}
	far, near := t.Dest, t.Source
	if model.Bool(w.Incoming) {
		far, near = near, far
	}
	site := strings.ToLower(model.Str(w.Site))
	switch {
	case model.Str(w.Device) != "" && !strings.EqualFold(p.device, *w.Device) && near.String() != *w.Device,
		model.Str(w.User) != "" && !strings.EqualFold(p.user, *w.User),
		model.Str(w.App) != "" && a.App != *w.App && kind(a.App) != *w.App,
		model.Str(w.Port) != "" && !strings.EqualFold(*w.Port, fmt.Sprintf("%s %d", t.Protocol, t.DstPort)),
		model.Str(w.Address) != "" && far.String() != *w.Address,
		site != "" && far.String() != site && !strings.EqualFold(a.Host, site) && !strings.HasSuffix(strings.ToLower(a.Host), "."+site):
		return false
	}
	// Without the interfaces, the zones are only known by the addresses.
	return a.In != "" || model.Bool(w.Honeypot) || model.Str(w.Device)+model.Str(w.User)+site+model.Str(w.Address) != ""
}

// UseCut sets how open connections end.
func (s *Server) UseCut() { s.Cut, s.Refuse = diag.CutThese, diag.Refuse }
