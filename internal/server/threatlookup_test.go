package server

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestSought(t *testing.T) {
	for in, out := range map[string]string{
		"198.51.100.7":                  "address 198.51.100.7",
		"198.51.100[.]7":                "address 198.51.100.7",
		"198.51.100.0/24":               "network 198.51.100.0/24",
		"2001:db8::1":                   "address 2001:db8::1",
		"Evil.Example.":                 "domain evil.example",
		"evil.example/x?y":              "domain evil.example",
		"hxxps://evil[.]example:8443/a": "domain evil.example",
		"http://198.51.100.7/a":         "address 198.51.100.7",
		"D4:1D:8C:D9:8F:00:B2:04:E9:80:09:98:EC:F8:42:7E": "hash d41d8cd98f00b204e9800998ecf8427e",
		"nothing": "", "a b.example": "", "": "", "http://": "",
	} {
		w, err := sought(in)
		got := ""
		if err == nil {
			got = string(w.kind) + " " + w.value
		}
		if got != out {
			t.Errorf("%q: %q, not %q", in, got, out)
		}
	}
}

func TestLookup(t *testing.T) {
	s, _, _ := newServer(t)
	c := model.Clone(s.engine.View())
	static := func(name string, v ...string) api.Address {
		return api.Address{Name: name, Type: api.AddressTypeStatic, Values: &v}
	}
	c.Addresses = append(c.Addresses, static("one", "198.51.100.0/24"), static("two", "198.51.100.0/25", "203.0.113.0/24"), static("fine", "198.51.100.200"),
		api.Address{Name: "both", Type: api.AddressTypeGroup, Members: &[]string{"two"}})
	c.ThreatBlocking = &api.ThreatBlocking{Enabled: model.Ptr(true), Zones: &[]string{"outside"}, Lists: &[]string{"one", "both"}, Exceptions: &[]string{"fine"},
		Rules: &[]api.ThreatRule{{List: "one", Action: model.Ptr(api.ThreatRuleActionLog)}},
		Overrides: &[]api.ThreatOverride{{Value: "203.0.113.7", Action: api.ThreatOverrideActionAllow}, {Value: "198.51.100.9", Action: api.ThreatOverrideActionAllow, Lists: &[]string{"both"}},
			{Value: "192.0.2.4", Action: api.ThreatOverrideActionBlock}}}
	if p := model.Validate(c); len(p) > 0 {
		t.Fatal(p)
	}
	c = model.Effective(c)
	for v, want := range map[string]struct {
		verdict, by string
		matches     int
		override    bool
	}{
		"198.51.100.1":   {"blocked", "both", 2, false},
		"198.51.100.9":   {"logged", "one", 2, true},
		"198.51.100.130": {"logged", "one", 1, false},
		"198.51.100.200": {"allowed", "fine", 1, false},
		"203.0.113.7":    {"allowed", "overrides", 1, true},
		"192.0.2.4":      {"blocked", "overrides", 0, true},
		"192.0.2.5":      {"clear", "", 0, false},
	} {
		w, err := sought(v)
		if err != nil {
			t.Fatal(err)
		}
		out := api.ThreatLookup{Verdict: api.ThreatLookupVerdictClear}
		s.lookAddress(c, w, &out)
		if string(out.Verdict) != want.verdict || model.Str(out.By) != want.by || len(out.Matches) != want.matches || (out.Override != nil) != want.override {
			t.Errorf("%s: %+v", v, out)
		}
	}
}

func TestCompare(t *testing.T) {
	rs := func(l ...string) (out []ipset.Range) {
		for _, v := range l {
			r, _ := ipset.Parse(v)
			out = append(out, r)
		}
		return ipset.Merge(out)
	}
	c := compare([]string{"a", "b", "c"}, objects.Contents{"a": rs("192.0.2.1", "192.0.2.9", "198.51.100.0/24"), "b": rs("198.51.100.7"), "c": rs("192.0.2.1")})
	if c.unique["a"] != 1 || c.unique["b"] != 0 || len(c.overlap["a"]) != 2 || c.overlap["b"][0].List != "a" {
		t.Errorf("%+v", c)
	}
	h := hints(model.Config{}, api.Address{}, rs("8.8.8.0/24"))
	if len(h) != 1 {
		t.Error(h)
	}
}
