package report

import (
	"fmt"
	"testing"
	"time"
)

func key(device, site, app string) Key {
	var k Key
	k[Kind], k[Device], k[Site], k[App], k[Action] = Connections, device, site, app, "allow"
	return k
}

func TestCountAndSearch(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	s := Open(dir)
	s.Keep(90)
	s.Add(now, key("aa", "example.com", "web"), Count{Count: 2, Sent: 10, Received: 100})
	s.Add(now, key("bb", "example.com", "web"), Count{Count: 1, Sent: 1, Received: 1})
	s.Add(now, key("bb", "video.example", "films"), Count{Count: 1, Received: 5000})
	s.Called("bb", "Tablet", now)
	kind := func(a string) string { return map[string]string{"films": "video"}[a] }
	check := func(s *Store, span string) {
		t.Helper()
		r := s.Read(Query{Range: span, By: []string{"site", "category", "device+site"}, Limit: 10, Category: kind}, now)
		if r.Total.Count != 4 || r.Lists[0].Rows[0].Key != "video.example" || r.Lists[0].Rows[1].Devices != 2 || r.Lists[1].Rows[0].Key != "video" || r.Lists[2].Total != 3 {
			t.Errorf("%s: %+v", span, r)
		}
		for q, want := range map[string]int64{"device:tablet": 2, "device:bb -category:video": 1, "example.com": 3, "site:exam*": 3, "user:none": 4, "app:films": 1, "nothing": 0, "app:films or device:aa": 3, "site:a,example.com not device:bb": 2} {
			if n := s.Read(Query{Range: span, Search: q, Category: kind}, now).Total.Count; n != want {
				t.Errorf("%s %q: %d instead of %d", span, q, n, want)
			}
		}
	}
	for by, want := range map[string]string{"": "bb", "-traffic": "bb", "traffic": "aa", "name": "aa", "-name": "bb"} {
		r := s.Read(Query{Range: "day", By: []string{"device"}, Limit: 1, Sort: by, Label: func(_, k string) string { return s.NameOf(k) }}, now)
		if r.Lists[0].Rows[0].Key != want {
			t.Errorf("sorted by %q: %+v", by, r.Lists[0].Rows)
		}
	}
	for _, span := range []string{"hour", "day", "week", "month", "quarter", "year"} {
		check(s, span)
	}
	s.Save()
	again := Open(dir)
	again.Keep(90)
	check(again, "hour")
	check(again, "month")
	if again.NameOf("bb") != "Tablet" {
		t.Error("the name is gone")
	}
}

// A flood of different servers must not fill the memory or the disk.
func TestLimit(t *testing.T) {
	now := time.Now()
	s := Open(t.TempDir())
	s.Keep(90)
	const n = 60_000
	for i := range n {
		s.Add(now, key("aa", fmt.Sprintf("s%d.example", i), "web"), Count{Count: 1})
	}
	r := s.Read(Query{Range: "day", By: []string{"site"}}, now)
	if r.Total.Count != n {
		t.Errorf("counted %d", r.Total.Count)
	}
	if r.Lists[0].Total >= n {
		t.Error("every site was kept")
	}
}
