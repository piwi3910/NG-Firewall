package dnsfilter

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

func example() api.DnsFilter {
	return api.DnsFilter{
		Enabled: model.Ptr(true), Intercept: model.Ptr(true), Answer: model.Ptr(api.DnsFilterAnswerNoSuchName), AcceptTerms: model.Ptr(true),
		Allow: &[]string{"Good.Example.", "a.example"}, SafeSearch: &api.SafeSearch{Google: model.Ptr(true), Youtube: model.Ptr(api.SafeSearchYoutubeStrict)},
		Categories: &[]api.DnsCategory{{Name: "phishing", For: api.DnsCategoryForEveryone}, {Name: "games", For: api.DnsCategoryForGroups, Sources: &[]string{"two", "one"}}},
		Lists:      &[]api.DnsList{{Name: "My list", Kind: api.DnsListKindBlock, Url: "https://lists.example/a", Disabled: model.Ptr(true)}, {Name: "b", Kind: api.DnsListKindAllow, Url: "https://lists.example/b", RefreshMinutes: model.Ptr(60)}},
		Groups:     &[]api.DnsGroup{{Name: "Children", Networks: &[]string{"192.168.1.10", "10.0.0.0/24"}, Categories: &[]string{"games"}, Lists: &[]string{"b"}}},
		Rewrites: &[]api.DnsRewrite{{Name: "nas", Domain: "NAS.example.com", Type: api.DnsRewriteTypeA, Value: "10.0.0.5"},
			{Name: "nas-children", Domain: "nas.example.com", Type: api.DnsRewriteTypeA, Value: "10.0.0.6", Group: model.Ptr("Children"), Ttl: model.Ptr(5)}},
	}
}

// answer is d as Nexora gives it back: other spelling, other order, and
// categories that are off.
func answer(t *testing.T, d document) document {
	t.Helper()
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var out document
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	out.Allowlist = []string{"a.example", "good.example"}
	out.Categories = []category{{Key: "malware", Mode: "off"}, {Key: "games", Mode: "groups", Sources: []source{{"one", true}, {"three", false}, {"two", true}}}, {Key: "phishing", Mode: "everyone"}}
	out.Lists[0], out.Lists[1] = out.Lists[1], out.Lists[0]
	for i := range out.Rewrites {
		out.Rewrites[i].Name = "nas.example.com"
	}
	return out
}

func text(f api.DnsFilter) string { b, _ := json.Marshal(f); return string(b) }

func TestThereAndBack(t *testing.T) {
	f := example()
	if got := adopt(f, answer(t, settings(f))); !reflect.DeepEqual(got, f) {
		t.Errorf("settings changed on their way\nwas %s\ngot %s", text(f), text(got))
	}
}

func TestAdoptChanges(t *testing.T) {
	f := example()
	d := answer(t, settings(f))
	d.Allowlist = nil
	d.SafeSearch = &safeSearch{YouTube: "off"}
	d.Categories[1].Mode = "off"
	d.Lists = append(d.Lists, filterList{Name: "new", Kind: "block", URL: "https://lists.example/new", Refresh: 86400, Enabled: true})
	d.Rewrites = append(d.Rewrites, rewriteRecord{Name: "nas", Type: "CNAME", Value: "x.example"})
	want := example()
	want.Allow, want.SafeSearch = nil, nil
	*want.Categories = (*want.Categories)[:1]
	(*want.Groups)[0].Categories = nil
	*want.Lists = append(*want.Lists, api.DnsList{Name: "new", Kind: api.DnsListKindBlock, Url: "https://lists.example/new"})
	*want.Rewrites = append(*want.Rewrites, api.DnsRewrite{Name: "nas-2", Domain: "nas", Type: api.DnsRewriteTypeCNAME, Value: "x.example"})
	if got := adopt(f, d); !reflect.DeepEqual(got, want) {
		t.Errorf("want %s\ngot  %s", text(want), text(got))
	}
	if !reflect.DeepEqual(f, example()) {
		t.Error("the configuration that was passed in changed")
	}
}
