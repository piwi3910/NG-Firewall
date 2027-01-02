package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestWebFilter(t *testing.T) {
	c := appsConfig()
	c.WebFilters = &[]api.WebFilter{{Name: "off"}, {Name: "kids", Unnamed: model.Ptr(api.WebFilterUnnamedBlock), Block: &[]string{"x.example"}}}
	c.Policies[4].WebFilter = model.Ptr("kids")
	c.Policies = append([]api.Policy{{Name: "watch", From: "inside", To: "outside", Action: "continue", Log: model.Ptr(true)}}, c.Policies...)
	// Behind policies that wait for the app.
	c.Policies = slices.Insert(c.Policies, 5, api.Policy{Name: "late", From: "inside", To: "outside", Action: "continue", Log: model.Ptr(true)})
	r := Render(c, nil)
	rules := r.Ruleset(nil)
	has(t, "app_rest", chain(rules, "app_rest"), "goto wait_for_app", "goto ask_rest", "0x00100000 != 0 goto blocked_rest", "accept")
	if s := chain(rules, "app_rest"); strings.Index(s, "goto ask_rest") > strings.Index(s, "counter name policy_rest") {
		t.Error("counts before the web filter decided:\n", s)
	}
	has(t, "ask_rest", chain(rules, "ask_rest"), "or 0x00000002 queue to 302")
	has(t, "blocked_rest", chain(rules, "blocked_rest"), `log prefix "W rest deny"`, "goto refuse")
	has(t, "note_watch", chain(rules, "note_watch"), "meta mark and 0x00000fff == 0 counter name policy_watch log prefix")
	has(t, "note_late", chain(rules, "note_late"), "meta mark and 0x00180000 == 0 counter name policy_late log prefix")
	has(t, "file", r.Files[WebFiltersFile].Content, `"name": "kids"`, `"stopUnnamed": true`, `"x.example"`)

	c.Policies[4].Tls = model.Ptr(api.PolicyTlsCheck) // work
	c.Policies[6].Tls = model.Ptr(api.PolicyTlsCheck) // rest
	c.Decryption = &api.Decryption{Enabled: model.Ptr(true)}
	r = Render(c, nil)
	has(t, "settings of the proxy", r.Files[DecryptFile].Content, `"webFilter": "kids"`, `"webFilters": [`)
	loads(t, rules)
}
