package render

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func threeZones() model.Config {
	port := func(name, addr string) api.Interface {
		return api.Interface{Name: name, Type: "ethernet", Mode: "static", Addresses: &[]string{addr}}
	}
	c := model.Config{
		Interfaces: []api.Interface{port("wan", "203.0.113.2/24"), port("lan", "10.0.0.1/24"), port("dmz", "192.168.1.1/24")},
		Zones:      []api.Zone{{Name: "outside", Interfaces: []string{"wan"}}, {Name: "inside", Interfaces: []string{"lan"}, Access: &[]api.ZoneAccess{"https"}}, {Name: "servers", Interfaces: []string{"dmz"}}},
		Addresses:  []api.Address{{Name: "guest", Type: "static", Values: &[]string{"10.0.0.9"}}, {Name: "bad", Type: "static", Values: &[]string{"198.51.100.0/24"}}},
		Users:      []api.User{{Name: "kid"}, {Name: "admin", Role: model.Ptr(api.RoleAdmin)}},
	}
	c.System.Hostname = "fw"
	c.System.Timezone = model.Ptr("Europe/Brussels")
	model.Normalize(&c)
	return c
}

func rulesOf(t *testing.T, c model.Config) string {
	t.Helper()
	e := model.Effective(c)
	rules := Ruleset(e, objects.New(t.TempDir()+"/objects", func() {}).Resolve(e), nil)
	cmd := exec.Command("unshare", "-n", "nft", "-c", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if b, err := cmd.CombinedOutput(); err != nil {
		if _, e := exec.LookPath("nft"); e != nil || strings.Contains(string(b), "not permitted") {
			t.Log("not checked with nft")
		} else {
			t.Fatalf("%v: %s\n%s", err, b, rules)
		}
	}
	return rules
}

// An update turns the old lists into policies. The rules must stay the same,
// line by line.
func TestConversionKeepsTheRules(t *testing.T) {
	c := threeZones()
	c.Policies = []api.Policy{
		{Name: "web", From: "inside", To: "outside", Action: "allow", Log: model.Ptr(true)},
		{Name: "bad", From: "outside", To: "servers", Sources: &[]string{"bad"}, Action: "deny"},
		{Name: "in", From: "outside", To: "servers", Action: "allow", Services: &[]string{"https", "ssh"}},
	}
	c.PolicyRoutes = &[]api.PolicyRoute{
		{Name: "not", From: "inside", Normal: model.Ptr(true), Destinations: &[]string{"bad"}},
		{Name: "other", From: "inside", Sources: &[]string{"guest"}, Gateway: model.Ptr("203.0.113.9"), Strict: model.Ptr(true)},
	}
	c.SourceNat = []api.SourceNat{
		{Name: "keep", To: "outside", Sources: &[]string{"guest"}, Destinations: &[]string{"bad"}, Keep: model.Ptr(true)},
		{Name: "first", From: model.Ptr("servers"), To: "outside"},
		{Name: "fixed", From: model.Ptr("inside"), To: "outside", Services: &[]string{"smtp"}, Address: model.Ptr("203.0.113.7")},
		{Name: "net", To: "outside", InsidePrefix: model.Ptr("fd00:1::/56"), OutsidePrefix: model.Ptr("2001:db8:1::/56")},
		{Name: "internet", To: "outside", Ipv6: model.Ptr(true)},
	}
	c.DestinationNat = []api.DestinationNat{
		{Name: "ssh", From: "outside", Protocol: "tcp", Port: "2222", Target: "192.168.1.5", TargetPort: model.Ptr("22"), Sources: &[]string{"guest"}},
		{Name: "games", From: "outside", Protocol: "udp", Port: "4000-4100", Target: "192.168.1.6"},
		{Name: "again", From: "outside", Protocol: "tcp", Port: "2222", Target: "192.168.1.7"},
	}
	c.PublishedServices = &[]api.PublishedService{{Name: "shop", From: []string{"outside", "inside"}, Mode: "tcp", Port: 8443, Servers: []api.PublishedServer{{Name: "a", Address: "192.168.1.10", Port: 80}}}}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	before := rulesOf(t, c)
	model.Modernize(&c)
	if model.Legacy(c) {
		t.Fatal("something old is left")
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	if after := rulesOf(t, c); after != before {
		b := strings.Split(before, "\n")
		for i, l := range strings.Split(after, "\n") {
			if i >= len(b) || b[i] != l {
				t.Errorf("line %d is now %q", i+1, l)
			}
		}
	}
}

func TestPartsOfPolicies(t *testing.T) {
	clock = func() time.Time { return time.Date(2026, 3, 27, 12, 0, 0, 0, time.UTC) } // summer time starts on the 29th
	defer func() { clock = time.Now }()
	c := threeZones()
	c.TimeRanges = &[]api.TimeRange{{Name: "school", Periods: []api.TimePeriod{{Name: "day", Days: &[]api.TimePeriodDays{"friday", "monday"}, Start: model.Ptr("08:00"), End: model.Ptr("16:00")}}}}
	c.Standards = &[]api.Standard{
		{Name: "internet", To: "outside", Sender: &api.PolicySender{Use: model.Ptr(api.PolicySenderUseOutgoing)}},
		{Name: "calm", From: model.Ptr("outside"), To: "inside", Quiet: model.Ptr(true)},
		{Name: "calm-here", From: model.Ptr("outside"), To: model.Firewall, Quiet: model.Ptr(true)},
	}
	c.ServerPools = &[]api.ServerPool{{Name: "shop", Servers: []api.PublishedServer{{Name: "a", Address: "192.168.1.10", Port: 80}, {Name: "b", Address: "192.168.1.11", Port: 80}}}}
	c.RuleSets = &[]api.RuleSet{{Name: "dns", Policies: []api.Policy{
		{Name: "bad", Destinations: &[]string{"bad"}, Services: &[]string{"dns"}, Action: "deny"},
		{Name: "ok", Services: &[]string{"dns"}, Action: "allow"},
	}}}
	c.Policies = []api.Policy{
		{Name: "look", Action: "continue", Log: model.Ptr(true), LogKeyword: model.Ptr("debug")},
		{Name: "base", From: "inside", To: "outside", Action: "apply", RuleSet: model.Ptr("dns")},
		{Name: "base2", From: "servers", To: "outside", Action: "apply", RuleSet: model.Ptr("dns")},
		{Name: "kid", From: "inside", To: "outside", Users: &[]string{"kid"}, During: &[]string{"school"}, Action: "deny"},
		{Name: "kid-out", From: "inside", To: "outside", Users: &[]string{"kid"}, Action: "allow", WayOut: &api.PolicyWayOut{Gateway: model.Ptr("203.0.113.9")}, Sender: &api.PolicySender{Use: model.Ptr(api.PolicySenderUseAddress), Address: model.Ptr("203.0.113.7")}},
		{Name: "bad", From: "outside", To: "servers", Sources: &[]string{"bad"}, Action: "deny", Log: model.Ptr(true)},
		{Name: "shop", From: "outside", Services: &[]string{"http"}, Action: "allow", SendTo: &api.SendTo{Pool: model.Ptr("shop")}},
		{Name: "ssh", From: "outside", Services: &[]string{"ssh"}, Action: "allow", SendTo: &api.SendTo{Address: model.Ptr("192.168.1.5"), Port: model.Ptr("2022")}},
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	rules := rulesOf(t, c)
	for _, want := range []string{
		"jump policy_base.bad\n", "chain policy_base2.ok {",
		"meta time @t_school jump policy_kid\n",
		"elements = { 1774594800-1774623599, 1774850400-1774879199,", // Friday at +1, Monday at +2
		"log prefix \"N look continue\"",
		"tcp dport 80 ip saddr @a4_bad counter name policy_bad log prefix \"L bad deny\" group",
		"tcp dport 22 dnat ip to 192.168.1.5:2022",
		"tcp dport { 2022 } counter name policy_ssh accept",
		"ip saddr @u4_kid-out ct mark set",
		"snat ip to 203.0.113.7",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("missing %q", want)
		}
	}
	if t.Failed() {
		t.Log(rules)
	}
}
