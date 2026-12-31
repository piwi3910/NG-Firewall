package model

import (
	"strings"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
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
		"aiGateway.port: The SSH bastion":                       func(c *Config, _ *api.AiGateway) { c.Bastion = &api.Bastion{Enabled: Ptr(true), Port: Ptr(4000)} },
		"aiGateway.providers.claude.key: Enter the API key":     func(_ *Config, g *api.AiGateway) { (*g.Providers)[0].Key = nil },
		"aiGateway.providers.home.address: Enter an address":    func(_ *Config, g *api.AiGateway) { (*g.Providers)[1].Address = Ptr("http://127.0.0.1:5305") },
		"aiGateway.providers.claude.address: The firewall know": func(_ *Config, g *api.AiGateway) { (*g.Providers)[0].Address = Ptr("https://example.com") },
		"aiGateway.models.fast.targets: There is no provider":   func(_ *Config, g *api.AiGateway) { (*g.Models)[0].Targets = &[]string{"other/x"} },
		"aiGateway.models.fast.targets: \"x\" is not a target":  func(_ *Config, g *api.AiGateway) { (*g.Models)[0].Targets = &[]string{"x"} },
		"aiGateway.profiles.family.models: There is no model":   func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Models = &[]string{"big"} },
		"aiGateway.profiles.family.users":                       func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Users = &[]string{"nobody"} },
		"aiGateway.profiles.family.budget.dollars":              func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Budget.Dollars = Ptr(0) },
		"aiGateway.profiles: Add a profile":                     func(_ *Config, g *api.AiGateway) { (*g.Profiles)[0].Disabled = Ptr(true) },
	} {
		c := good()
		change(&c, c.AiGateway)
		if s := check(c); !strings.Contains(s, want) {
			t.Errorf("%q is missing, got %q", want, s)
		}
	}
}
