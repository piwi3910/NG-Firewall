package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestWebFirewall(t *testing.T) {
	exception := func(x api.WebFirewallRuleException) func(*api.PublishedService) {
		return func(s *api.PublishedService) {
			x.Name = "x"
			s.Protection.Exceptions = &[]api.WebFirewallRuleException{x}
		}
	}
	for name, c := range map[string]struct {
		change func(*api.PublishedService)
		want   string // part of the path and message, or nothing when all is well
	}{
		"plain":            {func(*api.PublishedService) {}, ""},
		"mode":             {func(s *api.PublishedService) { s.Protection.Mode = Ptr(api.WebFirewallMode("hard")) }, `protection mode "hard"`},
		"passthrough":      {func(s *api.PublishedService) { s.Mode = "tls-passthrough" }, "protection mode Only https"},
		"level":            {func(s *api.PublishedService) { s.Protection.Level = Ptr(5) }, "protection level The level"},
		"app":              {func(s *api.PublishedService) { s.Protection.Apps = &[]api.WebFirewallApp{"drupal"} }, "protection apps"},
		"empty exception":  {exception(api.WebFirewallRuleException{Path: Ptr("/")}), "exceptions x rule Enter"},
		"the sum":          {exception(api.WebFirewallRuleException{Rule: Ptr(949110)}), "exceptions x rule 949110"},
		"our own rule":     {exception(api.WebFirewallRuleException{Rule: Ptr(10010)}), "exceptions x rule 10010"},
		"too large":        {exception(api.WebFirewallRuleException{Rule: Ptr(10001)}), ""},
		"JSON field":       {exception(api.WebFirewallRuleException{Field: Ptr("json.user.name")}), ""},
		"PHP field":        {exception(api.WebFirewallRuleException{Field: Ptr("item[0]")}), ""},
		"another action":   {exception(api.WebFirewallRuleException{Field: Ptr("a,ctl:ruleEngine=Off")}), "exceptions x field"},
		"end of the rule":  {exception(api.WebFirewallRuleException{Field: Ptr("a\"\nSecRuleEngine Off")}), "exceptions x field"},
		"line end only":    {exception(api.WebFirewallRuleException{Field: Ptr("a\n")}), "exceptions x field"},
		"path with quotes": {exception(api.WebFirewallRuleException{Path: Ptr("/a\" \"id:1")}), "exceptions x path"},
	} {
		s := api.PublishedService{Name: "shop", From: []string{"outside"}, Mode: "http", Port: 80, Servers: []api.PublishedServer{{Name: "one", Address: "10.0.0.1", Port: 80}},
			Protection: &api.WebFirewallProtection{Mode: Ptr(api.WebFirewallModeBlock)}}
		c.change(&s)
		v := &checker{c: Config{PublishedServices: &[]api.PublishedService{s}}}
		v.webFirewall()
		var got []string
		for _, p := range v.problems {
			got = append(got, strings.Join(p.Path, " ")+" "+p.Message)
		}
		if all := strings.Join(got, "\n"); (c.want == "") != (all == "") || !strings.Contains(all, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}
