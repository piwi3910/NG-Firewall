package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func withDecryption() model.Config {
	block, yes := api.IpsModeBlock, model.Ptr(true)
	c := model.Config{
		Zones:      []api.Zone{{Name: "in", Interfaces: []string{"a0"}}, {Name: "out", Interfaces: []string{"b0"}}, {Name: "dmz", Interfaces: []string{"c0"}}},
		Addresses:  []api.Address{{Name: "tv", Type: api.AddressTypeStatic, Values: &[]string{"10.0.0.9"}}},
		Ips:        &api.Ips{Enabled: yes},
		Decryption: &api.Decryption{Enabled: yes, ExceptAddresses: &[]string{"tv"}},
		Policies: []api.Policy{
			{Name: "first", From: "in", To: "out", Users: &[]string{"kid"}, Action: api.PolicyActionDeny},
			{Name: "open", From: "in", To: "out", Action: api.PolicyActionAllow, Ips: &block, Decrypt: yes, Log: yes},
			{Name: "after", From: "in", To: "out", Action: api.PolicyActionAllow},
			{Name: "other", From: "in", To: "dmz", Action: api.PolicyActionAllow, Ips: &block},
		},
	}
	model.Normalize(&c)
	return c
}

func TestDecryptionRules(t *testing.T) {
	c := withDecryption()
	r := Render(c, objects.Contents{"tv": nil})
	rules := r.Ruleset(nil)
	has(t, rules, rules, "set a4_tv", `iifname { "a0" } tcp dport { 443, 8443 } fib daddr . mark oifname { "b0" } jump decrypt_in_to_out`,
		`iifname "lo" meta mark and 0x00400000 != 0 accept`)
	// An earlier policy that denies decides first, a later one is not asked.
	has(t, rules, part(rules, "chain decrypt_in_to_out"), "jump d_policy_first", "jump d_policy_open")
	has(t, rules, part(rules, "chain d_policy_first"), "ether saddr @um_first goto d_users_first")
	has(t, rules, part(rules, "chain d_policy_open"), `log prefix "D open allow"`, "redirect to :28002")
	has(t, rules, part(rules, "chain opened_open"), "udp dport { 443, 8443 } ip saddr @a4_tv", "udp dport { 443, 8443 } reject")
	for _, no := range []string{"d_policy_after", "decrypt_in_to_dmz", "opened_other"} {
		if strings.Contains(rules, no) {
			t.Errorf("rules have %s", no)
		}
	}
	if r.Files[DecryptFile].Content == "" || !strings.Contains(r.Files[DecryptFile].Content, `"block": 28002`) {
		t.Errorf("settings: %q", r.Files[DecryptFile].Content)
	}
}

func TestDecryptionByApp(t *testing.T) {
	c := withDecryption()
	c.Policies[0].Apps = &[]string{"social"}
	c.Policies[1].Apps = &[]string{"web"}
	r := Render(c, objects.Contents{})
	rules := r.Ruleset(nil)
	has(t, rules, part(rules, "chain d_users_first"), "ct label set 0 return")
	has(t, rules, part(rules, "chain d_policy_open"), "ct label set 1 return")
	// What the app policies leave over, also when no policy is left.
	has(t, rules, part(rules, "chain d_decides_after"), "ct label set 2", "ct label 1 goto decrypt_by_app", "accept")
	has(t, rules, part(rules, "chain decrypt_in_to_out"), "jump d_policy_after", "ct label 1 goto decrypt_by_app")
	has(t, rules, part(rules, "chain decrypt_by_app"), `log prefix "A - allow"`, "redirect to :28002")
	has(t, "settings", r.Files[DecryptFile].Content, `"name": "after"`, `"action": "deny"`)
	if strings.Contains(r.Files[DecryptFile].Content, `"name": "other"`) {
		t.Error("a policy between other zones takes part")
	}
}

// A policy that blocks types of files needs to see them, also without the
// scanner, and the service has to know which policy it is.
func TestFileTypesOfPolicies(t *testing.T) {
	c := withDecryption()
	c.Decryption, c.Ips = nil, nil
	c.Policies[1].Ips, c.Policies[1].Decrypt, c.Policies[3].Ips = nil, nil, nil
	if r := Render(c, objects.Contents{}); r.Files[DecryptFile].Content != "" {
		t.Error("it runs without a reason")
	}
	c.Policies[1].BlockFileTypes = &[]string{"pdf"}
	r := Render(c, objects.Contents{})
	has(t, r.Ruleset(nil), part(r.Ruleset(nil), "chain decrypt_by_app"), "redirect to :")
	has(t, "settings", r.Files[DecryptFile].Content, `"files": [`, `"pdf"`)
	loads(t, r.Ruleset(nil))
}

func TestDecryptionFollowsPolicyRoutes(t *testing.T) {
	c := withDecryption()
	if f := Render(c, objects.Contents{}).Files[DecryptFile].Content; strings.Contains(f, "wayMask") {
		t.Errorf("asks for marks without policy routes: %s", f)
	}
	c.Interfaces = []api.Interface{{Name: "b0", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeDhcp}}
	c.PolicyRoutes = &[]api.PolicyRoute{{Name: "r", From: "in", Interface: model.Ptr("b0")}}
	if f := Render(c, objects.Contents{}).Files[DecryptFile].Content; !strings.Contains(f, `"wayMask": 2130706432`) || !strings.Contains(f, `"wayBack": 2147483648`) {
		t.Errorf("got %s", f)
	}
}

func TestNothingDecryptsWhenOff(t *testing.T) {
	for name, change := range map[string]func(*model.Config){
		"decryption off": func(c *model.Config) { c.Decryption.Enabled = nil },
		"inspection off": func(c *model.Config) { c.Ips.Enabled = nil },
		"policy off":     func(c *model.Config) { c.Policies[1].Disabled = model.Ptr(true) },
	} {
		c := withDecryption()
		change(&c)
		r := Render(c, objects.Contents{})
		if rules := r.Ruleset(nil); strings.Contains(rules, "decrypt") || strings.Contains(rules, "clear_") || strings.Contains(rules, "2800") || strings.Contains(rules, "a4_tv") {
			t.Errorf("%s: rules still decrypt", name)
		}
		for _, u := range r.Units {
			if u.Name == DecryptUnit {
				t.Errorf("%s: the proxy still runs", name)
			}
		}
	}
}

func TestChecksCertificatesWithoutInspection(t *testing.T) {
	c := withDecryption()
	c.Ips = nil
	c.Policies[1].Decrypt, c.Policies[1].Tls, c.Policies[1].Ips = nil, model.Ptr(api.PolicyTlsCheck), nil
	rules := Render(c, objects.Contents{}).Ruleset(nil)
	has(t, rules, part(rules, "chain d_policy_open"), "redirect to :28008")
	has(t, rules, part(rules, "chain input"), "ct status dnat tcp dport 28008 accept")
	if strings.Contains(rules, "28009") {
		t.Error("looks for our own servers")
	}
}

func TestOpensOwnServers(t *testing.T) {
	c := withDecryption()
	c.Policies[1].Tls, c.Policies[1].Decrypt = model.Ptr(api.PolicyTlsOwnServers), nil
	r := Render(c, objects.Contents{"tv": nil})
	rules := r.Ruleset(nil)
	has(t, rules, part(rules, "chain decrypt_servers"), "tcp dport != 28009 socket transparent 1 meta mark set meta mark or 0x00400000 accept", "ip saddr @a4_tv accept",
		`iifname { "a0" } tcp dport { 443, 8443 } fib daddr . mark oifname { "b0" } jump servers_in_to_out`)
	has(t, rules, part(rules, "chain servers_in_to_out"), "jump s_policy_first", "jump s_policy_open")
	has(t, rules, part(rules, "chain s_policy_open"), "goto s_proxy_open")
	has(t, rules, part(rules, "chain s_proxy_open"), "tproxy ip to :28009", "tproxy ip6 to :28009", `log prefix "D open allow"`)
	has(t, rules, part(rules, "chain input"), "meta mark and 0x00400000 != 0 meta l4proto tcp accept")
	if strings.Contains(rules, "d_policy_open") {
		t.Error("also intercepts it as a connection to a server elsewhere")
	}
}

func TestScanRules(t *testing.T) {
	c := withDecryption()
	c.Antivirus = &api.Antivirus{Enabled: model.Ptr(true), ExceptHosts: &[]string{"example.com"}, MaxSize: model.Ptr(25)}
	c.Policies[1].Antivirus, c.Policies[1].Ips = model.Ptr(api.AntivirusModeBlock), nil
	c.Policies[3].Antivirus = model.Ptr(api.AntivirusModeDetect)
	r := Render(c, objects.Contents{"tv": nil})
	rules := r.Ruleset(nil)
	has(t, rules, rules, `iifname { "a0" } tcp dport { 80, 8080, 443, 8443 } fib daddr . mark oifname { "b0" } jump decrypt_in_to_out`, "ct status dnat tcp dport 28015-28018 accept",
		"tcp dport { 443, 8443 } ip saddr @a4_tv accept")
	has(t, rules, part(rules, "chain d_ways_open"), "tcp dport != { 443, 8443, 80, 8080 } accept", `log prefix "D open allow"`,
		"tcp dport { 443, 8443 } redirect to :28016", "meta l4proto tcp redirect to :28018")
	// Without decryption only what is not encrypted goes there.
	other := part(rules, "chain d_ways_other")
	has(t, rules, other, "tcp dport != { 80, 8080 } accept", "redirect to :28017")
	if strings.Contains(other, "443") {
		t.Error(other)
	}
	has(t, rules, r.Files[DecryptFile].Content, `"maxSize": 26214400`, AntivirusSocket)
	has(t, rules, r.Files[ScannerFile].Content, "StreamMaxLength 25M", "MaxScanSize 100M")

	// It works without decryption, and off it leaves nothing behind.
	c.Decryption = nil
	rules = Render(c, objects.Contents{}).Ruleset(nil)
	has(t, rules, part(rules, "chain d_ways_open"), "tcp dport != { 80, 8080 } accept")
	c.Antivirus.Enabled = nil
	r = Render(c, objects.Contents{})
	if s := r.Ruleset(nil); strings.Contains(s, "decrypt") || r.Files[ScannerFile].Content != "" || r.Files[DecryptFile].Content != "" {
		t.Error("something is left")
	}
}

// The proxy has to know the policy when that changes requests, but opens only
// what it needs for that.
func TestRequestsChange(t *testing.T) {
	c := withDecryption()
	ai := api.PolicyAiGatewayOnly
	c.Policies[1].Ips, c.Policies[1].Decrypt, c.Policies[1].Ai, c.Policies[2].TenantRestriction = nil, nil, &ai, model.Ptr("work")
	c.Ips = nil
	c.TenantRestrictions = &[]api.TenantRestriction{{Name: "work", Services: &[]api.TenantService{{Service: "slack", Tenants: &[]string{"T1", "E2"}}}}}
	c.AiGateway = &api.AiGateway{Enabled: model.Ptr(true)}
	r := Render(c, objects.Contents{"tv": nil})
	rules := r.Ruleset(nil)
	has(t, rules, part(rules, "chain d_decides_open"), "ct label set 1", "goto decrypt_by_app")
	has(t, rules, part(rules, "chain opened_after"), "udp dport { 443, 8443 } reject")
	has(t, "settings", r.Files[DecryptFile].Content, `"ai": "gateway-only"`, `"tenants": "work"`, `"X-Slack-Allowed-Workspaces": "T1,E2"`, `"X-Slack-Allowed-Workspaces-Requester": "T1"`, AiGatewayTaken)
	c.AiGateway, c.TenantRestrictions = nil, nil
	if r := Render(c, objects.Contents{"tv": nil}); r.Files[DecryptFile].Content != "" {
		t.Error("the proxy runs for nothing")
	}
}

// Who is left out from a service has a label of their own, and so has what comes
// through the proxy.
func TestTenantLabels(t *testing.T) {
	c := withDecryption()
	c.Ips = nil
	c.Policies[1].Ips, c.Policies[1].Decrypt, c.Policies[1].TenantRestriction = nil, nil, model.Ptr("work")
	c.TenantRestrictions = &[]api.TenantRestriction{{Name: "work", Services: &[]api.TenantService{
		{Service: "google", Tenants: &[]string{"example.com"}, BypassUsers: &[]string{"kid"}, BypassSources: &[]string{"tv"}},
		{Service: "slack", Tenants: &[]string{"T1"}},
		{Service: "github", Disabled: model.Ptr(true), Tenants: &[]string{"e"}, BypassSources: &[]string{"tv"}},
	}}}
	r := Render(c, objects.Contents{"tv": nil})
	rules := r.Ruleset(nil)
	labels := part(rules, "chain tenant_labels")
	has(t, rules, rules, "jump tenant_labels", "@um_tenant.work.google")
	has(t, rules, labels, "ether saddr @um_tenant.work.google", "ip saddr @a4_tv", "ct label set")
	has(t, "settings", r.Files[DecryptFile].Content, `"bypass": `)
	if strings.Contains(rules, "tenant.work.github") || strings.Contains(r.Files[DecryptFile].Content, "Github") || strings.Count(r.Files[DecryptFile].Content, `"bypass"`) != 1 {
		t.Errorf("a service that is off is restricted:\n%s", r.Files[DecryptFile].Content)
	}

	c.Policies[1].TenantRestriction = nil
	c.Proxy = &api.ProxyServer{Enabled: model.Ptr(true), From: &[]string{"in"}, TenantRestriction: model.Ptr("work")}
	r = Render(c, objects.Contents{"tv": nil})
	has(t, "settings", r.Files[DecryptFile].Content, `"proxied": `, `"proxyTenants": "work"`)
}
