package model

import (
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// AiModelRE has the names that programs can ask for. They write them as they
// know them from the service, also with the name of the maker in front.
var AiModelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)

var headerRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// AiGateway returns the settings of the AI gateway with its port filled in, and
// whether it runs.
func AiGateway(c Config) (api.AiGateway, bool) {
	var g api.AiGateway
	if c.AiGateway != nil {
		g = *c.AiGateway
	}
	if g.Port == nil {
		g.Port = Ptr(4000)
	}
	return g, Bool(g.Enabled)
}

// AiTarget takes a target apart into the provider and its name for the model.
func AiTarget(s string) (provider, name string, ok bool) {
	provider, name, ok = strings.Cut(s, "/")
	return provider, name, ok && provider != "" && name != ""
}

func (v *checker) aiGateway() {
	if v.c.AiGateway == nil {
		return
	}
	g, on := AiGateway(v.c)
	p := func(more ...string) []string { return append(at("aiGateway"), more...) }
	unique := func(section, name string, seen map[string]bool) {
		if seen[name] {
			v.add(p(section, name), "%q is used twice", name)
		}
		seen[name] = true
	}
	refs(v, byName(v.c.Zones, func(z api.Zone) string { return z.Name }), "zone", List(g.From), p("from"))
	if on && len(List(g.From)) == 0 {
		v.add(p("from"), "Choose the zones that may use the gateway")
	}
	if *g.Port < 1024 || *g.Port > 65535 || *g.Port >= 20000 && *g.Port <= 28100 || *g.Port >= 5300 && *g.Port <= 5310 {
		v.add(p("port"), "Use a port from 1024 to 65535. The firewall needs 5300 to 5310 and 20000 to 28100 itself")
	}
	shares := func(zones []string) bool {
		return slices.ContainsFunc(zones, func(z string) bool { return slices.Contains(List(g.From), z) })
	}
	if b, runs := Bastion(v.c); on && runs && *b.Port == *g.Port {
		v.add(p("port"), "The SSH bastion uses this port")
	}
	if on && IsServer(v.c) && CentralServerPort(v.c) == *g.Port {
		v.add(p("port"), "The central server uses this port")
	}
	for _, s := range Published(v.c) {
		if on && s.Port == *g.Port && shares(s.From) {
			v.add(p("port"), "The published service %s uses this port", s.Name)
		}
	}

	providers := map[string]bool{}
	for _, x := range Items(g.Providers) {
		unique("providers", x.Name, providers)
		if !nameRE.MatchString(x.Name) {
			v.add(p("providers", x.Name), "%q is not a valid name. %s", x.Name, nameRule)
		}
		address := Str(x.Address)
		switch {
		case !x.Type.Valid():
			v.add(p("providers", x.Name, "type"), "%q is not a service. Choose other for one that understands the OpenAI format", x.Type)
		case x.Type != api.AiProviderTypeOther && address != "":
			v.add(p("providers", x.Name, "address"), "The firewall knows the address of this service. Choose the type other for another address")
		case x.Type == api.AiProviderTypeOther && !aiAddress(address):
			v.add(p("providers", x.Name, "address"), "Enter an address such as http://192.168.1.20:11434/v1")
		case x.Type != api.AiProviderTypeOther && Str(x.Key) == "":
			v.add(p("providers", x.Name, "key"), "Enter the API key of your account at this service")
		}
	}
	models := map[string]bool{}
	for _, x := range Items(g.Models) {
		unique("models", x.Name, models)
		if !AiModelRE.MatchString(x.Name) {
			v.add(p("models", x.Name), "%q cannot be the name of a model. Use letters, digits, dots, dashes, slashes, colons and underscores", x.Name)
		}
		if len(List(x.Targets)) == 0 {
			v.add(p("models", x.Name, "targets"), "Add who answers, such as anthropic/claude-sonnet-5-6")
		}
		v.aiTargets(providers, x.Targets, x.Balance, p("models", x.Name))
	}
	tools := map[string]bool{}
	for _, x := range Items(g.ToolServers) {
		unique("toolServers", x.Name, tools)
		switch {
		case !nameRE.MatchString(x.Name):
			v.add(p("toolServers", x.Name), "%q is not a valid name. %s", x.Name, nameRule)
		case strings.Contains(x.Name, "__"):
			// The gateway puts two of them between the server and its tool.
			v.add(p("toolServers", x.Name), "Use no two underscores next to each other")
		}
		if !aiAddress(x.Address) {
			v.add(p("toolServers", x.Name, "address"), "Enter an address such as http://192.168.1.20:8000/mcp")
		}
		if h := Str(x.Header); h != "" && !headerRE.MatchString(h) {
			v.add(p("toolServers", x.Name, "header"), "%q cannot be the name of a header", h)
		}
	}
	classes := map[string]bool{}
	for _, x := range Items(g.PromptClasses) {
		unique("promptClasses", x.Name, classes)
		if !nameRE.MatchString(x.Name) {
			v.add(p("promptClasses", x.Name), "%q is not a valid name. %s", x.Name, nameRule)
		}
		if !slices.ContainsFunc(List(x.Examples), func(s string) bool { return strings.TrimSpace(s) != "" }) {
			v.add(p("promptClasses", x.Name, "examples"), "Add examples of such questions. About ten work well")
		}
		if c := x.Certainty; c != nil && (*c < 0 || *c > 100) {
			v.add(p("promptClasses", x.Name, "certainty"), "Enter 0 to 100 percent")
		}
	}
	people := byName(v.c.Users, func(u api.User) string { return u.Name })
	for _, x := range v.c.Groups {
		people[x.Name] = api.User{}
	}
	addrs := byName(v.c.Addresses, func(a api.Address) string { return a.Name })
	profiles := map[string]bool{}
	for _, x := range Items(g.Profiles) {
		unique("profiles", x.Name, profiles)
		at := func(f ...string) []string { return p(append([]string{"profiles", x.Name}, f...)...) }
		if !nameRE.MatchString(x.Name) {
			v.add(at(), "%q is not a valid name. %s", x.Name, nameRule)
		}
		refs(v, people, "user or group", List(x.Users), at("users"))
		refs(v, addrs, "address object", List(x.Sources), at("sources"))
		v.aiNames(models, "model", x.Models, at("models"))
		v.aiNames(tools, "tool server", x.Tools, at("tools"))
		for f, n := range map[string]*int{"requestsPerMinute": x.RequestsPerMinute, "tokensPerMinute": x.TokensPerMinute} {
			if n != nil && (*n < 1 || *n > 100_000_000) {
				v.add(at(f), "Enter a number above 0, or leave it empty for no limit")
			}
		}
		for _, k := range List(x.Mask) {
			if !k.Valid() {
				v.add(at("mask"), "%q is not a kind of personal data. Choose emails, cards, accounts or keys", k)
			}
		}
		if b := x.Budget; b != nil {
			if b.Period != nil && *b.Period != "" && !b.Period.Valid() {
				v.add(at("budget", "period"), "Choose day, week or month")
			}
			if b.Tokens != nil && *b.Tokens < 1 {
				v.add(at("budget", "tokens"), "Enter a number above 0, or leave it empty for no limit")
			}
			if b.Dollars != nil && (*b.Dollars < 1 || *b.Dollars > 1_000_000) {
				v.add(at("budget", "dollars"), "Enter 1 to 1000000 dollars, or leave it empty for no limit")
			}
		}
	}
	ranges := byName(List(v.c.TimeRanges), func(r api.TimeRange) string { return r.Name })
	rules := map[string]bool{}
	for _, x := range Items(g.Rules) {
		unique("rules", x.Name, rules)
		at := func(f ...string) []string { return p(append([]string{"rules", x.Name}, f...)...) }
		if !nameRE.MatchString(x.Name) {
			v.add(at(), "%q is not a valid name. %s", x.Name, nameRule)
		}
		v.aiNames(models, "model", x.Models, at("models"))
		v.aiNames(profiles, "profile", x.Profiles, at("profiles"))
		v.aiNames(classes, "prompt class", x.PromptClasses, at("promptClasses"))
		refs(v, ranges, "time range", List(x.During), at("during"))
		for f, n := range map[string]*int{"minTokens": x.MinTokens, "maxTokens": x.MaxTokens, "busyAt": x.BusyAt} {
			if n != nil && *n < 1 {
				v.add(at(f), "Enter a number above 0, or leave it empty")
			}
		}
		if x.MinTokens != nil && x.MaxTokens != nil && *x.MinTokens > *x.MaxTokens {
			v.add(at("maxTokens"), "This is less than the smallest number of tokens, so no question fits")
		}
		if n := x.BudgetUsed; n != nil && (*n < 1 || *n > 100) {
			v.add(at("budgetUsed"), "Enter 1 to 100 percent, or leave it empty")
		}
		switch targets := len(List(x.Targets)); {
		case Bool(x.Refuse) && targets > 0:
			v.add(at("targets"), "This rule refuses, so nobody can answer. Remove the targets")
		case Bool(x.Refuse) && x.BusyAt != nil:
			v.add(at("busyAt"), "This rule refuses, so it has no targets that can be busy")
		case !Bool(x.Refuse) && targets == 0:
			v.add(at("targets"), "Add who answers, or let the rule refuse")
		}
		v.aiTargets(providers, x.Targets, x.Balance, at())
	}
	if on && !slices.ContainsFunc(Items(g.Profiles), func(x api.AiProfile) bool { return !Bool(x.Disabled) }) {
		v.add(p("profiles"), "Add a profile that says who may use the gateway")
	}
}

func (v *checker) aiNames(known map[string]bool, kind string, names *[]string, path []string) {
	for _, n := range List(names) {
		if !known[n] {
			v.add(path, "There is no %s named %q", kind, n)
		}
	}
}

// aiTargets checks who answers for the model or rule at path.
func (v *checker) aiTargets(providers map[string]bool, targets *[]string, balance *api.AiBalance, path []string) {
	at := append(slices.Clone(path), "targets")
	seen := map[string]bool{}
	for _, t := range List(targets) {
		provider, _, ok := AiTarget(t)
		switch {
		case !ok:
			v.add(at, "%q is not a target. Write the provider, a slash and its name for the model", t)
		case !providers[provider]:
			v.add(at, "There is no provider named %q", provider)
		case seen[t]:
			v.add(at, "%s is there twice", t)
		}
		seen[t] = true
	}
	if balance != nil && *balance != "" && !balance.Valid() {
		v.add(append(slices.Clone(path), "balance"), "Choose in-order, spread, least-busy or fastest")
	}
}

// aiAddress reports whether s is the base address of a service. The firewall
// itself is not one: its own services must not be reached through the gateway.
func aiAddress(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	h := u.Hostname()
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		return a.Zone() == "" && !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() && !a.IsMulticast()
	}
	return HostName(h) && !strings.EqualFold(strings.TrimSuffix(h, "."), "localhost")
}
