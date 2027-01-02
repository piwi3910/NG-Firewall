package aigateway

import (
	"cmp"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway/front"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// document is what PUT /admin/settings of Fast LLM Proxy takes.
type document struct {
	Providers []provider `json:"providers"`
	Models    []aiModel  `json:"models"`
	Callers   []caller   `json:"callers"`
	Classes   []class    `json:"classes,omitempty"`
	Tools     []tools    `json:"tool_servers,omitempty"`
}

type class struct {
	Name     string   `json:"name"`
	Examples []string `json:"examples"`
	Margin   *float64 `json:"min_margin,omitempty"`
}

type tools struct {
	Name        string  `json:"name"`
	Address     string  `json:"url"`
	Description string  `json:"description,omitempty"`
	Key         string  `json:"upstream_api_key,omitempty"`
	Header      string  `json:"auth_header,omitempty"`
	Scheme      *string `json:"auth_scheme,omitempty"`
	Enabled     bool    `json:"enabled"`
}

type rule struct {
	Callers []string `json:"callers,omitempty"`
	When    when     `json:"when"`
	Targets []target `json:"targets,omitempty"`
	Balance string   `json:"balance,omitempty"`
	Deny    *deny    `json:"deny,omitempty"`
	Tag     string   `json:"tag"`
}

type when struct {
	Class      string `json:"class,omitempty"`
	MinTokens  *int   `json:"min_prompt_tokens,omitempty"`
	MaxTokens  *int   `json:"max_prompt_tokens,omitempty"`
	BudgetUsed *int   `json:"min_budget_used_percent,omitempty"`
	BusyAt     *int   `json:"max_inflight_per_backend,omitempty"`
}

type deny struct {
	Status  int    `json:"status"`
	Message string `json:"message"`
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
	Balance     string   `json:"balance,omitempty"`
	Rules       []rule   `json:"rules,omitempty"`
}

type target struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
}

type caller struct {
	Name     string   `json:"name"`
	Models   []string `json:"models"`
	Tools    []string `json:"tool_servers,omitempty"`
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

var balances = map[api.AiBalance]string{api.AiBalanceSpread: "weighted", api.AiBalanceLeastBusy: "least-loaded", api.AiBalanceFastest: "lowest-latency"}

func balance(b *api.AiBalance) string {
	if b == nil {
		return ""
	}
	return balances[*b]
}

func targets(l *[]string) []target {
	var out []target
	for _, t := range model.List(l) {
		if p, n, ok := model.AiTarget(t); ok {
			out = append(out, target{Provider: p, Model: n})
		}
	}
	return out
}

// rules are those for the model name that hold at now. The gateway does not
// know our time ranges, so it gets other settings when one starts or ends.
func rules(c model.Config, g api.AiGateway, name string, now time.Time) []rule {
	var out []rule
	for _, x := range model.Items(g.Rules) {
		if model.Bool(x.Disabled) || len(model.List(x.Models)) > 0 && !slices.Contains(*x.Models, name) || !model.Holds(c, x.During, now) {
			continue
		}
		r := rule{
			Callers: model.List(x.Profiles), Targets: targets(x.Targets), Balance: balance(x.Balance), Tag: x.Name,
			When: when{MinTokens: x.MinTokens, MaxTokens: x.MaxTokens, BudgetUsed: x.BudgetUsed, BusyAt: x.BusyAt},
		}
		if model.Bool(x.Refuse) {
			r.Deny = &deny{Status: http.StatusForbidden, Message: cmp.Or(model.Str(x.Message), "A rule of the AI gateway of the firewall does not allow this")}
		}
		kinds := model.List(x.PromptClasses)
		if len(kinds) == 0 {
			kinds = []string{""}
		}
		for _, k := range kinds { // a rule there has one kind of question
			r.When.Class = k
			out = append(out, r)
		}
	}
	return out
}

// settings is the gateway of c in the words of Fast LLM Proxy, as it has to be
// at now.
func settings(c model.Config, now time.Time) document {
	g, _ := model.AiGateway(c)
	d := document{Providers: []provider{}, Models: []aiModel{}, Callers: []caller{}}
	for _, x := range model.Items(g.Providers) {
		p := provider{Name: x.Name, Known: string(x.Type), Key: model.Str(x.Key)}
		if x.Type == api.AiProviderTypeOther {
			p.Known, p.Kind, p.Address, p.Protocol = "", "static", model.Str(x.Address), "openai"
		}
		d.Providers = append(d.Providers, p)
	}
	for _, x := range model.Items(g.Models) {
		d.Models = append(d.Models, aiModel{
			Name: x.Name, Description: model.Str(x.Description), Targets: targets(x.Targets), Balance: balance(x.Balance),
			Rules: rules(c, g, x.Name, now),
		})
	}
	for _, x := range model.Items(g.PromptClasses) {
		k := class{Name: x.Name, Examples: model.List(x.Examples)}
		if x.Certainty != nil {
			k.Margin = model.Ptr(float64(*x.Certainty) / 100)
		}
		d.Classes = append(d.Classes, k)
	}
	for _, x := range model.Items(g.ToolServers) {
		t := tools{Name: x.Name, Address: x.Address, Description: model.Str(x.Description), Key: model.Str(x.Key), Enabled: !model.Bool(x.Disabled)}
		if t.Header = model.Str(x.Header); t.Header != "" && !strings.EqualFold(t.Header, "Authorization") {
			t.Scheme = model.Ptr("") // the key alone
		}
		d.Tools = append(d.Tools, t)
	}
	// Profiles that are off stay, so that what they used is not forgotten.
	for _, x := range model.Items(g.Profiles) {
		c := caller{Name: x.Name, Models: model.List(x.Models), Tools: model.List(x.Tools), Requests: x.RequestsPerMinute, Tokens: x.TokensPerMinute}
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
	add := func(address string) {
		if u, err := url.Parse(address); err == nil && u.Hostname() != "" {
			out = append(out, u.Hostname())
		}
	}
	for _, x := range model.Items(g.Providers) {
		if x.Type == api.AiProviderTypeOther {
			add(model.Str(x.Address))
		}
	}
	for _, x := range model.Items(g.ToolServers) {
		add(x.Address)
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
