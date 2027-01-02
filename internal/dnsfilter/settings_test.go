package dnsfilter

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// own are domains that only the firewall knows.
var own = []string{"dns-filter.ngfw.internal", "home.arpa"}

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
	if got := adopt(f, answer(t, settings(f, own))); !reflect.DeepEqual(got, f) {
		t.Errorf("settings changed on their way\nwas %s\ngot %s", text(f), text(got))
	}
}

func TestAdoptChanges(t *testing.T) {
	f := example()
	d := answer(t, settings(f, own))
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

func resolving() api.DnsFilter {
	f := example()
	f.Upstreams = &[]api.DnsUpstream{
		{Name: "quad9", Protocol: api.DnsUpstreamProtocolDot, Address: model.Ptr("9.9.9.9:853"), TlsName: model.Ptr("dns.quad9.net")},
		{Name: "doh", Protocol: api.DnsUpstreamProtocolDoh, Url: model.Ptr("https://dns.example/dns-query"), Timeout: model.Ptr(3000), Disabled: model.Ptr(true)},
	}
	f.ForwardZones = &[]api.DnsForwardZone{{Domain: "Corp.example", Addresses: []string{"10.0.0.53:53"}, Validate: model.Ptr(true)}}
	f.Options = &[]api.DnsOption{{Name: "resolver.cache_min_ttl", Value: "60"}, {Name: "dnssec.validation", Value: "true"}, {Name: "access_control.allow_cidrs", Value: "192.168.1.0/24 10.0.0.1"}}
	return f
}

func TestResolution(t *testing.T) {
	f := resolving()
	d := answer(t, settings(f, own))
	if got := adopt(f, d); !reflect.DeepEqual(got, f) {
		t.Errorf("settings changed on their way\nwas %s\ngot %s", text(f), text(got))
	}
	// The firewall keeps what it needs for itself.
	if !same(d.AccessControl["allow_cidrs"], []string{"192.168.1.0/24", "10.0.0.1", "127.0.0.0/8", "::1/128"}) {
		t.Error("the firewall may not ask:", d.AccessControl)
	}
	if len(d.ForwardZones) != 3 || d.ForwardZones[2].Domain != "home.arpa" || d.ForwardZones[2].Addresses[0] != ourAddress || !d.ours() {
		t.Error("names of the firewall go elsewhere:", d.ForwardZones)
	}
	// Everything back to what it was.
	d = answer(t, settings(example(), own))
	if len(d.ForwardZones) != 0 || len(d.Upstreams) != 1 {
		t.Error("the usual settings are different:", d)
	}
	if got := adopt(f, d); got.Upstreams != nil || got.Options != nil || got.ForwardZones != nil {
		t.Error("something stayed:", text(got))
	}
	// A blocked name may get another answer in the screens.
	d.Resolver["block_mode"] = "refused"
	if got := adopt(f, d); *got.Answer != api.DnsFilterAnswerRefused {
		t.Error("another answer:", *got.Answer)
	}
}

func TestOwnDomains(t *testing.T) {
	c := model.Config{Interfaces: []api.Interface{{Name: "lan", Addresses: &[]string{"192.168.1.1/24", "10.1.0.1/16", "203.0.113.1/24", "fd12::1/64"}}}}
	c.Dns.Domain = model.Ptr("home.arpa")
	c.Dns.Hosts = &[]api.DnsHost{{Name: "nas.home.arpa"}, {Name: "*.app.example.com"}}
	got := ownDomains(c)
	want := []string{"dns-filter.ngfw.internal", "home.arpa", "app.example.com", "168.192.in-addr.arpa", "10.in-addr.arpa", "d.f.ip6.arpa"}
	if !reflect.DeepEqual(got, want) {
		t.Error(got)
	}
}
