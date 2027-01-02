package dnsfilter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// said is what Nexora says to the questions of our pages, by path.
var said = map[string]string{
	"/dashboard/series": `{"step_seconds":60,"points":[{"at":"2027-01-01T08:00:00Z","qps":2,"blocked_qps":0.5,"cache_hit_ratio":0.5,"cache_stale_ratio":0.1,"p50_ms":4},{"at":"2027-01-01T08:01:00Z","qps":0}]}`,
	"/dashboard/top":    `{"domains":[{"key":"dns-filter.ngfw.internal.","count":9},{"key":"www.example.com.","count":3}],"blocked_domains":[{"key":"ads.example.","count":2}],"clients":[{"key":"192.168.1.32","count":5}],"categories":[{"key":"malware","count":1}]}`,
	"/query-log": `{"next_cursor":"more","records":[
		{"time":"2027-01-01T08:00:03Z","client":"192.168.1.32","name":"ads.example.","qtype":"A","rcode":"NOERROR","filter":"blocked","category":"ads-tracking","list_name":"catalog:ads-tracking:hagezi-pro","rule":"ads.example.","duration_us":1500},
		{"time":"2027-01-01T08:00:02Z","client":"192.168.1.33","name":"dns-filter.ngfw.internal.","qtype":"A"},
		{"time":"2027-01-01T08:00:01Z","client":"192.168.1.33","name":"www.example.com.","qtype":"A","rcode":"NOERROR","filter":"none","cache":"hit"}]}`,
	"/filter-lists":      `[{"id":"a","name":"mine","url":"https://example.com/x","enabled":true,"entry_count":3},{"id":"b","name":"catalog:malware:urlhaus","category_key":"malware"}]`,
	"/filter-categories": `[{"key":"malware","name":"Malware","mode":"everyone","sources":[{"key":"urlhaus","list_id":"b","name":"URLhaus","enabled":true,"commercial_use":false,"last_error":"too slow"}]}]`,
	"/zones":             `[{"id":"z","name":"house.example.","kind":"primary","serial":7,"dnssec_enabled":true,"view_count":1},{"id":"c","name":"cat.example.","kind":"primary"}]`,
	"/zones/z/views":     `{"items":[{"id":"z","name":"default","is_default":true,"kind":"primary","state":"active"},{"id":"v","family_id":"z","name":"inside","is_default":false,"kind":"primary","state":"staged"}]}`,
	"/zones/z/dnssec":    `{"ds":["house.example. IN DS 1 13 2 AB"],"keys":[{"id":"k","role":"ksk","key_tag":1,"state":"active","ds_state":"pending"},{"id":"old","role":"zsk","state":"removed"}]}`,
	"/rpz-zones":         `[{"id":"r","name":"bad.rpz.","status":[{"records":10,"hits":2,"serial":3}]}]`,
	"/catalog-zones":     `[{"name":"cat.example.","members":[{"name":"house.example."}]}]`,
}

func TestPages(t *testing.T) {
	m, f, _ := start(t)
	settle(t, m)
	ctx := context.Background()
	name := func(a string) string {
		if a == "192.168.1.32" {
			return "tablet"
		}
		return ""
	}
	a, err := m.Activity(ctx, api.DnsRangeHour, name)
	if err != nil {
		t.Fatal(err)
	}
	if a.TotalQuestions != 120 || a.TotalBlocked != 30 || a.Cached[0] != 0.6 || a.Cached[1] != -1 || len(a.Names) != 1 || a.Names[0].Key != "www.example.com" || *a.Devices[0].Name != "tablet" {
		t.Errorf("%+v", a)
	}
	q, err := m.Questions(ctx, api.GetDnsQuestionsParams{}, name)
	if err != nil || len(q.Questions) != 2 || *q.Next != "more" {
		t.Fatal(q, err)
	}
	if x := q.Questions[0]; x.Result != api.DnsResultBlocked || *x.By != "hagezi-pro" || x.Name != "ads.example" || x.Milliseconds != 1.5 {
		t.Errorf("%+v", x)
	}
	if x := q.Questions[1]; x.Result != api.DnsResultAnswered || !x.Cached || x.DeviceName != nil {
		t.Errorf("%+v", x)
	}
	if q, _ := m.Questions(ctx, api.GetDnsQuestionsParams{Result: model.Ptr(api.DnsResultBlocked)}, name); len(q.Questions) != 1 || !strings.Contains(f.last, "filter=blocked") {
		t.Error(q, f.last)
	}
	l, err := m.Lists(ctx)
	if err != nil || len(l.Lists) != 1 || l.Lists[0].Name != "mine" {
		t.Fatal(l, err)
	}
	if x := l.Categories[0].Lists[0]; x.Name != "urlhaus" || !x.Used || !*x.NotCommercial || *x.Error != "too slow" {
		t.Errorf("%+v", x)
	}
	for list, id := range map[string]string{"mine": "a", "urlhaus": "b"} {
		if err := m.Refresh(ctx, list); err != nil || !strings.HasSuffix(f.last, "/filter-lists/"+id+"/refresh") {
			t.Error(err, f.last)
		}
	}
	if err := m.Refresh(ctx, "nothing"); !errors.Is(err, ErrUnknown) {
		t.Error(err)
	}
	z, err := m.Zones(ctx)
	if err != nil || len(z.Zones) != 4 {
		t.Fatal(z, err)
	}
	if x := z.Zones[0]; len(*x.Keys) != 1 || !(*x.Keys)[0].Waiting || len(*x.Ds) != 1 {
		t.Errorf("%+v", x)
	}
	if x := z.Zones[1]; x.Name != "house.example" || *x.View != "inside" || !*x.Waiting {
		t.Errorf("%+v", x)
	}
	if x := z.Zones[3]; x.Kind != api.DnsZoneStatusKindCatalog || (*x.Members)[0] != "house.example" {
		t.Errorf("%+v", x)
	}
	for _, x := range []struct {
		zone   string
		action api.RunDnsZoneActionParamsAction
		path   string
	}{
		{"house.example", api.RunDnsZoneActionParamsActionRenewKey, "/zones/z/dnssec/rollovers"},
		{"house.example", api.RunDnsZoneActionParamsActionMainKeyKnown, "/zones/z/dnssec/rollovers/ds-published"},
		{"bad.rpz", api.RunDnsZoneActionParamsActionRefresh, "/rpz-zones/r/refresh"},
	} {
		if err := m.RunZone(ctx, x.zone, x.action); err != nil || !strings.HasSuffix(f.last, x.path) {
			t.Error(x, err, f.last)
		}
	}
	if err := m.RunZone(ctx, "other.example", api.RunDnsZoneActionParamsActionRenewKey); !errors.Is(err, ErrUnknown) {
		t.Error(err)
	}
}

// page said what only our pages ask for, and says whether it did.
func (f *filter) page(w http.ResponseWriter, r *http.Request) bool {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	f.last = r.URL.RequestURI()
	if s, ok := said[path]; ok && r.Method == http.MethodGet {
		_, _ = io.WriteString(w, s)
		return true
	}
	if r.Method == http.MethodPost && (strings.HasSuffix(path, "/refresh") || strings.Contains(path, "/dnssec/rollovers")) {
		_, _ = io.WriteString(w, "{}")
		return true
	}
	return false
}
