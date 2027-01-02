package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestAiGateway(t *testing.T) {
	good := func() Config {
		return Config{
			Zones: []api.Zone{{Name: "lan"}, {Name: "wan"}},
			Users: []api.User{{Name: "kim"}},
			AiGateway: &api.AiGateway{
				Enabled: Ptr(true), From: &[]string{"lan"},
				Providers: &[]api.AiProvider{{Name: "claude", Type: "anthropic", Key: Ptr("k")}, {Name: "home", Type: "other", Address: Ptr("http://192.168.1.20:11434/v1")}},
				Models:    &[]api.AiModel{{Name: "fast", Targets: &[]string{"claude/claude-haiku-5-5", "home/org/small:7b"}}},
				Profiles:  &[]api.AiProfile{{Name: "family", Users: &[]string{"kim"}, Models: &[]string{"fast"}, Budget: &api.AiBudget{Dollars: Ptr(5)}}},
			},
		}
	}
	check := func(c Config) string {
		v := &checker{c: c}
		v.aiGateway()
		var out []string
		for _, p := range v.problems {
			out = append(out, strings.Join(p.Path, ".")+": "+p.Message)
		}
		return strings.Join(out, "\n")
	}
	if s := check(good()); s != "" {
		t.Fatal(s)
	}
	for want, change := range map[string]func(c *Config, g *api.AiGateway){
		"aiGateway.from: Choose the zones": func(_ *Config, g *api.AiGateway) { g.From = nil },
		"aiGateway.port: Use a port":       func(_ *Config, g *api.AiGateway) { g.Port = Ptr(5304) },
		"aiGateway.port: The published service web uses": func(c *Config, _ *api.AiGateway) {
			c.PublishedServices = &[]api.PublishedService{{Name: "web", Port: 4000, From: []string{"lan"}}}
		},
		"aiGateway.port: The SSH bastion":                          func(c *Config, _ *api.AiGateway) { c.Bastion = &api.Bastion{Enabled: Ptr(true), Port: Ptr(4000)} },
		"aiGateway.providers.claude.key: Enter the API key":        func(_ *Config, g *api.AiGateway) { (*g.Providers)[0].Key = nil },
		"aiGateway.providers.home.address: Enter an address":       func(_ *Config, g *api.AiGateway) { (*g.Providers)[1].Address = Ptr("http://127.0.0.1:5305") },
		"aiGateway.providers.claude.address: The firewall know":    func(_ *Config, g *api.AiGateway) { (*g.Providers)[0].Address = Ptr("https://example.com") },
		"aiGateway.models.fast.targets: There is no provider":      func(_ *Config, g *api.AiGateway) { (*g.Models)[0].Targets = &[]string{"other/x"} },
		"aiGateway.models.fast.targets: \"x\" is not a target":     func(_ *Config, g *api.AiGateway) { (*g.Models)[0].Targets = &[]string{"x"} },
		"aiGateway.profiles.family.models: There is no model":      func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Models = &[]string{"big"} },
		"aiGateway.profiles.family.users":                          func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Users = &[]string{"nobody"} },
		"aiGateway.profiles.family.budget.dollars":                 func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Budget.Dollars = Ptr(0) },
		"aiGateway.profiles.family.tools: There is no tool server": func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Tools = &[]string{"x"} },
		"aiGateway.models.fast.balance: Choose":                    func(_ *Config, g *api.AiGateway) { (*g.Models)[0].Balance = Ptr(api.AiBalance("x")) },
		"aiGateway.rules.r.targets: Add who answers":               func(_ *Config, g *api.AiGateway) { g.Rules = &[]api.AiRule{{Name: "r"}} },
		"aiGateway.rules.r.targets: This rule refuses": func(_ *Config, g *api.AiGateway) {
			g.Rules = &[]api.AiRule{{Name: "r", Refuse: Ptr(true), Targets: &[]string{"home/x"}}}
		},
		"aiGateway.rules.r.targets: There is no provider": func(_ *Config, g *api.AiGateway) { g.Rules = &[]api.AiRule{{Name: "r", Targets: &[]string{"x/y"}}} },
		"aiGateway.rules.r.during: ": func(_ *Config, g *api.AiGateway) {
			g.Rules = &[]api.AiRule{{Name: "r", Refuse: Ptr(true), During: &[]string{"night"}}}
		},
		"aiGateway.rules.r.promptClasses: There is no prompt class": func(_ *Config, g *api.AiGateway) {
			g.Rules = &[]api.AiRule{{Name: "r", Refuse: Ptr(true), PromptClasses: &[]string{"code"}}}
		},
		"aiGateway.rules.r.maxTokens: This is less": func(_ *Config, g *api.AiGateway) {
			g.Rules = &[]api.AiRule{{Name: "r", Refuse: Ptr(true), MinTokens: Ptr(5), MaxTokens: Ptr(4)}}
		},
		"aiGateway.promptClasses.code.examples: Add": func(_ *Config, g *api.AiGateway) {
			g.PromptClasses = &[]api.AiPromptClass{{Name: "code", Examples: &[]string{" "}}}
		},
		"aiGateway.toolServers.a__b: Use no two": func(_ *Config, g *api.AiGateway) {
			g.ToolServers = &[]api.AiToolServer{{Name: "a__b", Address: "http://a/mcp"}}
		},
		"aiGateway.toolServers.a.address: Enter an address": func(_ *Config, g *api.AiGateway) {
			g.ToolServers = &[]api.AiToolServer{{Name: "a", Address: "http://127.0.0.1/mcp"}}
		},
		"aiGateway.profiles: Add a profile": func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Disabled = Ptr(true) },
	} {
		c := good()
		change(&c, c.AiGateway)
		if s := check(c); !strings.Contains(s, want) {
			t.Errorf("%q is missing, got %q", want, s)
		}
	}
}

func TestCompanyAccounts(t *testing.T) {
	ai := api.PolicyAiGateway
	c := Config{
		Zones: []api.Zone{{Name: "lan"}, {Name: "wan"}}, Decryption: &api.Decryption{Enabled: Ptr(true)}, AiGateway: &api.AiGateway{Enabled: Ptr(true)},
		CompanyAccounts: &api.CompanyAccounts{Google: &[]string{"example.com"}, Microsoft: &[]string{"example.com"}, Slack: &[]string{"T0123ABCD"}, Openai: &[]string{"org-abc"}},
		Policies:        []api.Policy{{Name: "p", From: "lan", To: "wan", Action: api.PolicyActionAllow, Ai: &ai, CompanyAccounts: Ptr(true)}},
	}
	check := func(c Config) string {
		v := &checker{c: c}
		v.companyAccounts()
		var out []string
		for _, p := range v.problems {
			out = append(out, strings.Join(p.Path, ".")+": "+p.Message)
		}
		return strings.Join(out, "\n")
	}
	if s := check(c); s != "" {
		t.Fatal(s)
	}
	for want, change := range map[string]func(c *Config, p *api.Policy){
		"policies.p.ai: Turn on SSL":                     func(c *Config, _ *api.Policy) { c.Decryption = nil },
		"policies.p.ai: Turn on the AI gateway":          func(c *Config, _ *api.Policy) { c.AiGateway = nil },
		"policies.p.ai: Only a policy that allows":       func(_ *Config, p *api.Policy) { p.Action = api.PolicyActionDeny },
		"policies.p.companyAccounts: First enter":        func(c *Config, p *api.Policy) { p.Ai, c.CompanyAccounts = nil, nil },
		"companyAccounts.claude: \"me\" cannot be right": func(c *Config, _ *api.Policy) { c.CompanyAccounts.Claude = &[]string{"me"} },
		"companyAccounts.google: \"a,b.com\"":            func(c *Config, _ *api.Policy) { c.CompanyAccounts.Google = &[]string{"a,b.com"} },
	} {
		x := Clone(c)
		change(&x, &x.Policies[0])
		if s := check(x); !strings.Contains(s, want) {
			t.Errorf("%q is missing, got %q", want, s)
		}
	}
	if !AiRequest("openrouter.ai", "/api/v1/chat/completions") || AiRequest("openrouter.ai", "/models") || AiRequest("claude.ai", "/v1/") {
		t.Error("wrong requests go to the gateway")
	}
}
