package aigateway

import (
	"net/netip"
	"net/url"
	"slices"

	"github.com/piwi3910/NG-Firewall/internal/aigateway/front"
	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/identity"
	"github.com/piwi3910/NG-Firewall/internal/ipset"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

// document is what PUT /admin/settings of Fast LLM Proxy takes.
type document struct {
	Providers []provider `json:"providers"`
	Models    []aiModel  `json:"models"`
	Callers   []caller   `json:"callers"`
}

type provider struct {
	Name     string `json:"name"`
	Kind     string `json:"kind,omitempty"`
	Known    string `json:"catalogue_key,omitempty"`
	Address  string `json:"api_base,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Key      string `json:"upstream_api_key,omitempty"`
}

type aiModel struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Targets     []target `json:"targets"`
}

type target struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

type caller struct {
	Name     string   `json:"name"`
	Models   []string `json:"models"`
	Requests *int     `json:"requests_per_min,omitempty"`
	Tokens   *int     `json:"tokens_per_min,omitempty"`
	Budget   *budget  `json:"budget,omitempty"`
}

type budget struct {
	Window string `json:"window"`
	Tokens *int64 `json:"tokens_total,omitempty"`
	Cost   *int64 `json:"cost_total_micros,omitempty"`
}

var windows = map[api.AiBudgetPeriod]string{api.AiBudgetPeriodDay: "daily", api.AiBudgetPeriodWeek: "weekly", api.AiBudgetPeriodMonth: "monthly"}

// settings is g in the words of Fast LLM Proxy.
func settings(g api.AiGateway) document {
	d := document{Providers: []provider{}, Models: []aiModel{}, Callers: []caller{}}
	for _, x := range model.Items(g.Providers) {
		p := provider{Name: x.Name, Known: string(x.Type), Key: model.Str(x.Key)}
		if x.Type == api.AiProviderTypeOther {
			p.Known, p.Kind, p.Address, p.Protocol = "", "static", model.Str(x.Address), "openai"
		}
		d.Providers = append(d.Providers, p)
	}
	for _, x := range model.Items(g.Models) {
		m := aiModel{Name: x.Name, Description: model.Str(x.Description)}
		for _, t := range model.List(x.Targets) {
			if p, n, ok := model.AiTarget(t); ok {
				m.Targets = append(m.Targets, target{Provider: p, Model: n})
			}
		}
		d.Models = append(d.Models, m)
	}
	// Profiles that are off stay, so that what they used is not forgotten.
	for _, x := range model.Items(g.Profiles) {
		c := caller{Name: x.Name, Models: model.List(x.Models), Requests: x.RequestsPerMinute, Tokens: x.TokensPerMinute}
		if len(c.Models) == 0 {
			c.Models = []string{"*"}
		}
		if b := x.Budget; b != nil && (b.Tokens != nil || b.Dollars != nil) {
			c.Budget = &budget{Window: "monthly", Tokens: b.Tokens}
			if b.Period != nil && windows[*b.Period] != "" {
				c.Budget.Window = windows[*b.Period]
			}
			if b.Dollars != nil {
				c.Budget.Cost = model.Ptr(int64(*b.Dollars) * 1_000_000)
			}
		}
		d.Callers = append(d.Callers, c)
	}
	return d
}

// Private lists the hosts of services that have an address of their own. Fast
// LLM Proxy refuses addresses inside the network unless it is told about them.
func Private(g api.AiGateway) []string {
	var out []string
	for _, x := range model.Items(g.Providers) {
		if u, err := url.Parse(model.Str(x.Address)); err == nil && x.Type == api.AiProviderTypeOther && u.Hostname() != "" {
			out = append(out, u.Hostname())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// people works out which profile counts for which address, and who is there.
func people(c model.Config, known []identity.Known, contents objects.Contents) front.State {
	g, _ := model.AiGateway(c)
	s := front.State{Profiles: []front.Profile{}, Names: map[string]string{}}
	for _, x := range model.Items(g.Profiles) {
		if model.Bool(x.Disabled) {
			continue
		}
		p := front.Profile{Name: x.Name}
		for _, k := range model.List(x.Mask) {
			p.Mask = append(p.Mask, string(k))
		}
		p.ReplaceKey = model.Bool(x.ReplaceKey)
		// Programs that were not set up ask for a model by the name that the
		// service has for it.
		for _, m := range model.Items(g.Models) {
			if slices.Contains(model.List(x.Models), m.Name) {
				p.Models = append(p.Models, m.Name)
				for _, t := range model.List(m.Targets) {
					if _, n, ok := model.AiTarget(t); ok {
						p.Models = append(p.Models, n)
					}
				}
			}
		}
		slices.Sort(p.Models)
		p.Models = slices.Compact(p.Models)
		users, sources := model.List(x.Users), model.List(x.Sources)
		var from []ipset.Range
		for _, n := range sources {
			from = append(from, contents[n]...)
		}
		from = ipset.Merge(from)
		var is []ipset.Range
		switch {
		case len(users) == 0 && len(sources) == 0:
			p.Any = true
		case len(users) == 0:
			is = from
		default:
			for _, k := range known {
				if identity.Matches(c, users, k.User, k.Groups) && (len(sources) == 0 || ipset.Contains(from, k.Addr)) {
					is = append(is, ipset.Range{From: k.Addr, To: k.Addr})
				}
			}
			is = ipset.Merge(is)
		}
		for _, r := range is {
			p.Ranges = append(p.Ranges, r.From.String()+"-"+r.To.String())
		}
		s.Profiles = append(s.Profiles, p)
	}
	// The person counts more than the device, so users come last.
	for _, d := range c.Devices {
		for _, a := range model.List(d.Addresses) {
			if ip, err := netip.ParseAddr(a); err == nil {
				s.Names[ip.String()] = d.Name
			}
		}
	}
	for _, k := range known {
		if k.User != "" {
			s.Names[k.Addr.String()] = k.User
		}
	}
	return s
}

// Look returns a function for Manager.People that asks the engine.
func Look(known func(model.Config) []identity.Known, resolve func(model.Config) objects.Contents) func(model.Config) front.State {
	return func(c model.Config) front.State {
		c = model.Effective(c)
		var contents objects.Contents
		if g, _ := model.AiGateway(c); slices.ContainsFunc(model.Items(g.Profiles), func(p api.AiProfile) bool { return len(model.List(p.Sources)) > 0 }) {
			contents = resolve(c)
		}
		return people(c, known(c), contents)
	}
}
