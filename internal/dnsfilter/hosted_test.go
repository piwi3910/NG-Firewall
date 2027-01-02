package dnsfilter

import (
	"reflect"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func hosted() *[]api.DnsHosted {
	return &[]api.DnsHosted{
		{Name: "key/xfr", Settings: model.Ptr(`{"algorithm":"hmac-sha256"}`), Secret: model.Ptr("c2VjcmV0")},
		{Name: "no-validation/broken.example", Settings: model.Ptr(`{"reason":"their keys are wrong"}`)},
		{Name: "rpz/second.rpz", Settings: model.Ptr(`{"source_type":"file"}`), File: model.Ptr("bad.example CNAME .\n")},
		{Name: "rpz/first.rpz", Settings: model.Ptr(`{"source_type":"axfr","primary":"192.0.2.1:53"}`), Secret: model.Ptr("b3RoZXI=")},
		{Name: "catalog/cat.example", Settings: model.Ptr(`{"role":"producer"}`)},
		{Name: "zone/house.example", Settings: model.Ptr(`{"default_ttl":300, "kind":"primary"}`), Records: &[]string{"house.example. 300 NS ns.house.example."}},
		{Name: "view/house.example/inside", Settings: model.Ptr(`{"active":true,"cidrs":["10.0.0.0/8"]}`), Records: &[]string{"www.house.example. 300 A 10.0.0.1"}},
		{Name: "odoh", Settings: model.Ptr(`{"target_enabled":true}`)},
	}
}

func TestHostedThereAndBack(t *testing.T) {
	f := example()
	f.Hosted = hosted()
	d := answer(t, settings(f, own))
	if got := adopt(f, d); !reflect.DeepEqual(got, f) {
		t.Errorf("settings changed on their way\nwas %s\ngot %s", text(f), text(got))
	}
	// The same, for a firewall that did not have them yet.
	g := example()
	got := adopt(g, d)
	if back := adopt(got, answer(t, settings(got, own))); !reflect.DeepEqual(back, got) || len(*got.Hosted) != len(*f.Hosted) {
		t.Errorf("a second round changed settings\nwas %s\ngot %s", text(got), text(back))
	}
	// Nothing left means that Nexora removes everything, and keeps the keys
	// of the root zone.
	none := settings(example(), own)
	if none.Zones == nil || len(*none.Zones) != 0 || len(*none.Keys) != 0 || len(*none.Anchors) != 2 {
		t.Errorf("a configuration without zones asks for %+v", none)
	}
	if got := adopt(f, answer(t, none)); got.Hosted != nil {
		t.Errorf("removed zones stay: %s", text(got))
	}
	// An older Nexora says nothing about zones.
	old := d
	old.Keys, old.Anchors, old.Negative, old.Rpz, old.Catalogs, old.Zones, old.Odoh = nil, nil, nil, nil, nil, nil, nil
	if got := adopt(f, old); !reflect.DeepEqual(got.Hosted, f.Hosted) {
		t.Errorf("an older version changed %s", text(got))
	}
}

func TestViewThatWaits(t *testing.T) {
	f := example()
	f.Hosted = hosted()
	d := answer(t, settings(f, own))
	view := (*d.Zones)[0]["views"].([]any)[0].(object)
	view["active"] = false
	if !wantsViews(f) || !staged(f, d) {
		t.Error("a view that is not served yet is not noticed")
	}
	if got := adopt(f, d); !reflect.DeepEqual(got, f) {
		t.Errorf("a view that waits changed the configuration: %s", text(got))
	}
}

func TestTrustAnchors(t *testing.T) {
	f := example()
	d := answer(t, settings(f, own))
	*d.Anchors = append(*d.Anchors, object{"zone": "corp.example.", "ds": "1 8 2 ABCDEF0123"})
	got := adopt(f, d)
	if n := len(model.Items(got.Hosted)); n != 3 {
		t.Fatalf("%d trust anchors, not 3: %s", n, text(got))
	}
	if !strings.Contains(text(got), "trust-anchor/corp.example/1-abcdef01") || !strings.Contains(text(got), "trust-anchor/./20326-e06d44b8") {
		t.Errorf("names of trust anchors: %s", text(got))
	}
	if back := adopt(got, answer(t, settings(got, own))); !reflect.DeepEqual(back, got) {
		t.Errorf("trust anchors changed: %s", text(back))
	}
}
