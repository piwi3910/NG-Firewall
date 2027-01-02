package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestWebFilters(t *testing.T) {
	base := func() Config {
		return Config{
			Zones:      []api.Zone{{Name: "inside"}, {Name: "outside"}},
			WebFilters: &[]api.WebFilter{{Name: "kids", Categories: &[]api.WebCategoryName{"porn"}, Allow: &[]string{"a.example", "192.0.2.1"}}},
			Policies:   []api.Policy{{Name: "p", From: "inside", To: "outside", Action: "allow", WebFilter: ptr("kids")}},
		}
	}
	about := func(c Config) (out []string) {
		for _, p := range Validate(c) {
			if s := strings.Join(p.Path, " "); strings.Contains(s, "webFilter") {
				out = append(out, s+": "+p.Message)
			}
		}
		return out
	}
	if got := about(base()); len(got) > 0 {
		t.Error(got)
	}
	for name, change := range map[string]func(*Config){
		"unknown filter":   func(c *Config) { c.Policies[0].WebFilter = ptr("other") },
		"deny":             func(c *Config) { c.Policies[0].Action = "deny" },
		"continue":         func(c *Config) { c.Policies[0].Action, c.Policies[0].Log = "continue", ptr(true) },
		"firewall":         func(c *Config) { c.Policies[0].To = Firewall },
		"way out":          func(c *Config) { c.Policies[0].WayOut = &api.PolicyWayOut{Normal: ptr(true)} },
		"unknown category": func(c *Config) { (*c.WebFilters)[0].Categories = &[]api.WebCategoryName{"cats"} },
		"address of page":  func(c *Config) { (*c.WebFilters)[0].Block = &[]string{"https://x.example/page"} },
		"nothing allowed":  func(c *Config) { (*c.WebFilters)[0].OnlyAllowed, (*c.WebFilters)[0].Allow = ptr(true), nil },
	} {
		c := base()
		change(&c)
		if got := about(c); len(got) != 1 {
			t.Errorf("%s: %q", name, got)
		}
	}
	if !IdentifiesApps(base()) {
		t.Error("nothing looks for the website")
	}
}
