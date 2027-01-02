package render

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func appsConfig() model.Config {
	c := model.Config{
		System:     api.System{Hostname: "fw"},
		Interfaces: []api.Interface{{Name: "lan0", Type: "ethernet", Mode: "none"}, {Name: "wan0", Type: "ethernet", Mode: "none"}},
		Zones:      []api.Zone{{Name: "inside", Interfaces: []string{"lan0"}}, {Name: "outside", Interfaces: []string{"wan0"}}},
		Ips:        &api.Ips{Enabled: model.Ptr(true)},
		Apps:       &[]api.App{{Name: "erp", Domains: []string{"erp.example.com"}}},
	}
	add := func(name string, action api.PolicyAction, apps ...string) *api.Policy {
		c.Policies = append(c.Policies, api.Policy{Name: name, From: "inside", To: "outside", Action: action, Apps: &apps})
		return &c.Policies[len(c.Policies)-1]
	}
	add("first", api.PolicyActionAllow)
	add("videos", api.PolicyActionDeny, "video", "erp")
	add("social", api.PolicyActionReject, "social")
	add("work", api.PolicyActionAllow, "work").Ips = model.Ptr(api.IpsModeBlock)
	add("rest", api.PolicyActionAllow)
	add("nothing", api.PolicyActionDeny)
	model.Normalize(&c)
	return c
}

func chain(rules, name string) string {
	_, s, _ := strings.Cut(rules, "chain "+name+" {")
	s, _, _ = strings.Cut(s, "}\n  chain")
	return s
}

func TestApps(t *testing.T) {
	c := appsConfig()
	rules := Render(c, nil).Ruleset(nil)
	if !strings.Contains(Render(c, nil).Ruleset([]string{"lan0", "wan0"}), "ct state established "+appSettled) {
		t.Error("a connection could take the fast path before the policies decided, or after they refused it")
	}
	for name, want := range map[string]string{
		"app_videos": "meta mark set meta mark or 0x00001000 return",
		"app_work":   "goto wait_for_app",
		"app_rest":   "meta mark and 0x00001fff == 0x00001000 goto wait_for_app",
	} {
		if !strings.Contains(chain(rules, name), want) {
			t.Errorf("%s has no %q:\n%s", name, want, chain(rules, name))
		}
	}
	if strings.Contains(rules, "chain app_first") || strings.Contains(rules, "chain app_nothing") {
		t.Error("a policy waits for the app without a reason")
	}
	if w := chain(rules, "waiting_block"); !strings.Contains(w, `iifname . oifname { "lan0" . "wan0", "wan0" . "lan0" } queue`) {
		t.Errorf("the engine does not see connections from their start: %s", w)
	}
	c.System.IdentifyApps = model.Ptr(true)
	all := Render(c, nil).Ruleset(nil)
	if !strings.Contains(chain(all, "app_first"), "goto wait_for_app") {
		t.Error("a plain policy does not ask for the app")
	}
	c.System.IdentifyApps, c.Policies = nil, c.Policies[:1]
	if off := Render(c, nil); strings.Contains(off.Ruleset(nil), "app_") || off.Files[AppsFile].Content != "" {
		t.Error("something is left when no policy names an app")
	}
	loads(t, rules, all)
}

// loads tries whether the kernel would take rules.
func loads(t *testing.T, rules ...string) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("nft needs root to check rules")
	}
	queue := regexp.MustCompile(`queue (flags bypass )?to (symhash mod [0-9]+ offset )?[0-9]+`) // not every kernel has it
	for _, r := range rules {
		cmd := exec.Command("nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(queue.ReplaceAllString(r, "accept"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s\n%v", out, err)
		}
	}
}
