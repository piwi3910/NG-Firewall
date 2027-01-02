package model

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestCheckApps(t *testing.T) {
	for name, x := range map[string]struct {
		apps []api.App
		used []string
		to   string
		ok   bool
	}{
		"built-in app and category": {nil, []string{"netflix", "vpn"}, "b", true},
		"own app":                   {[]api.App{{Name: "erp", Domains: []string{"*.erp.example.com"}}}, []string{"erp"}, "b", true},
		"unknown":                   {nil, []string{"erp"}, "b", false},
		"twice":                     {nil, []string{"ssh", "ssh"}, "b", false},
		"in place of a known app":   {[]api.App{{Name: "netflix", Domains: []string{"x.example"}}}, []string{"netflix"}, "b", true},
		"name taken":                {[]api.App{{Name: "web", Domains: []string{"x.example"}}}, nil, "b", false},
		"no domain":                 {[]api.App{{Name: "erp"}}, nil, "b", false},
		"bad domain":                {[]api.App{{Name: "erp", Domains: []string{"https://x.example/"}}}, nil, "b", false},
		"to the firewall":           {nil, []string{"ssh"}, Firewall, false},
	} {
		v := &checker{c: Config{Apps: &x.apps, Policies: []api.Policy{{Name: "p", From: "a", To: x.to, Action: "deny", Apps: &x.used}}}}
		v.apps()
		if ok := len(v.problems) == 0; ok != x.ok {
			t.Errorf("%s: %v", name, v.problems)
		}
	}
}
