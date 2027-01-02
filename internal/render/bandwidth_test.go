package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func chainOf(rules, name string) string {
	_, s, _ := strings.Cut(rules, "chain "+name+" {\n")
	s, _, _ = strings.Cut(s, "\n  }")
	return s
}

func TestBandwidths(t *testing.T) {
	c := threeZones()
	each, low, highest := api.BandwidthShareEach, api.BandwidthPriorityLow, api.BandwidthPriorityHighest
	c.Bandwidths = &[]api.Bandwidth{
		{Name: "unused", DownloadMbit: model.Ptr(1)},
		{Name: "news", DownloadMbit: model.Ptr(100), Priority: &low},
		{Name: "kids", DownloadMbit: model.Ptr(20), UploadMbit: model.Ptr(5), Share: &each},
		{Name: "calls", Priority: &highest},
	}
	c.Shaping = &[]api.Shaping{{Interface: "wan", DownloadMbit: 900, UploadMbit: 400}}
	c.TimeRanges = &[]api.TimeRange{{Name: "day", Periods: []api.TimePeriod{{Name: "x", Start: model.Ptr("08:00"), End: model.Ptr("16:00")}}}}
	c.Standards = &[]api.Standard{{Name: "in", From: model.Ptr("outside"), To: "servers", Bandwidth: model.Ptr("news")}}
	c.Policies = []api.Policy{
		{Name: "downloads", From: "inside", To: "outside", Dscp: &[]api.Dscp{"cs1", "af11"}, During: &[]string{"day"}, Action: "continue", Bandwidth: model.Ptr("news")},
		{Name: "video", From: "inside", To: "outside", Apps: &[]string{"youtube"}, Action: "continue", Bandwidth: model.Ptr("kids")},
		{Name: "bad", From: "inside", To: "outside", Destinations: &[]string{"bad"}, Action: "deny"},
		{Name: "guest", From: "inside", To: "outside", Sources: &[]string{"guest"}, Dscp: &[]api.Dscp{"ef"}, Action: "allow", Bandwidth: model.Ptr("calls"), Sender: &api.PolicySender{Use: model.Ptr(api.PolicySenderUseOutgoing)}, WayOut: &api.PolicyWayOut{Gateway: model.Ptr("203.0.113.9")}},
		{Name: "to-kids", To: "inside", Action: "continue", Bandwidth: model.Ptr("kids"), BandwidthFor: model.Ptr(api.PolicyBandwidthForReceiver)},
		{Name: "all", From: "inside", To: "outside", Action: "allow"},
		{Name: "ssh", From: "outside", Services: &[]string{"ssh"}, Dscp: &[]api.Dscp{"cs2"}, Action: "allow", SendTo: &api.SendTo{Address: model.Ptr("192.168.1.5")}},
	}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	e := model.Effective(c)
	rules := Ruleset(e, objects.New(t.TempDir()+"/objects", func() {}).Resolve(e), nil)
	for chain, want := range map[string][]string{
		"forward":                  {"ct mark and 0x487000 vmap { 0x2000 : jump bandwidth_news, 0x3000 : jump bandwidth_kids, 0x4000 : jump bandwidth_calls, 0x5000 : jump bandwidth_kids.in }"},
		"policy_downloads":         {"ip dscp { cs1, af11 } goto matched_downloads", "ip6 dscp { cs1, af11 }"},
		"matched_downloads":        {"ct mark and 0x487000 == 0 ct mark set ct mark or 0x2000"},
		"app_video":                {"return", "goto matched_video"},
		"app_known":                {"ct mark set ct mark and 0xff878fff or"},
		"bandwidth_news":           {`ct direction reply limit name "bandwidth_news.down"`, "ct direction original counter name bandwidth_news.up"},
		"bandwidth_kids":           {"ct direction reply update @bandwidth_kids.down4 { ct original ip saddr limit rate over 2500000 bytes/second"},
		"bandwidth_kids.in":        {"ct direction original update @bandwidth_kids.down4 { ct reply ip saddr limit rate over 2500000 bytes/second", "ct direction reply update @bandwidth_kids.up4 { ct reply ip saddr limit"},
		"matched_to-kids":          {"ct mark set ct mark or 0x5000"},
		"bandwidth_priority":       {`oifname != { "wan" } accept`, "== 0x2000 meta priority set 1:1", "== 0x4000 meta priority set 1:4"},
		"b_from_inside_to_outside": {"meta time @t_day jump b_policy_downloads", "jump b_policy_bad", "jump b_policy_guest"},
		"b_policy_bad":             {"accept"},
		"matched_ssh":              {"or 0x2000"},
		"dstnat":                   {"ip dscp { cs2 }"},
		"srcnat":                   {"ip saddr @a4_guest ip dscp { ef }"},
		"route_new":                {"ip dscp { ef } ip saddr @a4_guest"},
	} {
		got := chainOf(rules, chain)
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("chain %s lacks %q:\n%s", chain, w, got)
			}
		}
	}
	for _, not := range []string{"bandwidth_unused", "b_policy_all", "b_policy_video"} {
		if strings.Contains(rules, not) {
			t.Errorf("%s is there", not)
		}
	}
	if got := PrioritizedBandwidths(model.Effective(c)); !slices.Equal(got, []BandwidthPriority{{0x2000, "1:1"}, {0x4000, "1:4"}}) {
		t.Error(got)
	}
	for i := range c.Policies {
		c.Policies[i].Apps = nil // the kernel of a test machine may have no queues
	}
	rulesOf(t, c)
	c.Policies, c.Standards = c.Policies[5:6], nil
	if rules := rulesOf(t, c); strings.Contains(rules, "bandwidth") || strings.Contains(rules, "0x487000 ==") {
		t.Error("rules without a use")
	}
}
