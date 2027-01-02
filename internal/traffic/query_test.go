package traffic

import (
	"fmt"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestSearch(t *testing.T) {
	l, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	add := func(minute int, action api.EventAction, policy, src, dst string, port int, app string) {
		e := event(api.EventKindPolicy, action, start.Add(time.Duration(minute)*time.Minute), Conn{"tcp", src, dst, 50000, port})
		e.Policy, e.App = optional(policy), optional(app)
		l.Add(e)
	}
	add(0, api.EventActionAllow, "guest", "192.168.1.10", "203.0.113.5", 443, "youtube")
	add(1, api.EventActionDeny, "", "192.168.1.11", "203.0.113.5", 25, "")
	add(2, api.EventActionReject, "no-servers", "10.0.0.2", "192.168.1.10", 443, "")
	add(3, api.EventActionAllow, "guest", "2001:db8::10", "2001:db8::1", 53, "dns")
	l.Add(api.Event{Time: start.Add(4 * time.Minute), Kind: api.EventKindSystem, Name: model.Ptr("eth0"), Text: model.Ptr("The link is down")})
	for search, want := range map[string]string{
		"":                            "[5 4 3 2 1]",
		"guest":                       "[4 1]",
		"guest youtube":               "[1]",
		"link down":                   "[5]",
		`"is down"`:                   "[5]",
		`"down is"`:                   "[]",
		"policy:guest":                "[4 1]",
		"policy:gue":                  "[]",
		"policy:gue*":                 "[4 1]",
		"policy:none kind:policy":     "[2]",
		"-policy:guest kind:policy":   "[3 2]",
		"action:blocked":              "[3 2]",
		"action:DENY":                 "[2]",
		"source:192.168.1.0/24":       "[2 1]",
		"address:192.168.1.10":        "[3 1]",
		"source:2001:db8::/32":        "[4]",
		"2001:db8::10":                "[4]",
		"source:2001:db8:0::10":       "[4]",
		"port:443 -app:youtube":       "[3]",
		"-port:443 -port:53 -port:25": "[5]",
		"unknown:guest":               "[]",
		"port:25,53":                  "[4 2]",
		"policy:guest or port:25":     "[4 2 1]",
		"(policy:guest or port:25) not app:youtube": "[4 2]",
	} {
		ids := []int64{}
		for _, e := range l.Find(Query{Search: search, Limit: 10}) {
			ids = append(ids, e.Id)
		}
		if fmt.Sprint(ids) != want {
			t.Errorf("%s: got %v, want %s", search, ids, want)
		}
	}
	if es := l.Find(Query{Before: 4, After: 1, Limit: 10}); len(es) != 2 || es[0].Id != 3 {
		t.Errorf("got %v", es)
	}
	if es := l.Find(Query{Since: start.Add(time.Minute), Until: start.Add(3 * time.Minute), Limit: 10}); len(es) != 2 || es[0].Id != 3 {
		t.Errorf("got %v", es)
	}

	for sort, want := range map[string]string{"time": "[1 2 3]", "-time": "[5 4 3]", "port": "[2 4 3]", "-port": "[3 1 4]", "source": "[3 1 2]", "policy": "[4 1 3]"} {
		ids := []int64{}
		for _, e := range l.Find(Query{Sort: sort, Limit: 3}) {
			ids = append(ids, e.Id)
		}
		if fmt.Sprint(ids) != want {
			t.Errorf("sorted by %s: got %v, want %s", sort, ids, want)
		}
	}
	if Sorts("nonsense") || !Sorts("-source") || !Sorts("") {
		t.Error("what can be sorted by")
	}

	s := l.Summary(Query{}, 0, start.Add(5*time.Minute))
	var allowed, stopped, other int
	for _, b := range s.Bars {
		allowed, stopped, other = allowed+b.Allowed, stopped+b.Blocked, other+b.Other
	}
	if s.Total != 5 || allowed != 2 || stopped != 2 || other != 1 || !s.From.Equal(start) || s.StepSeconds != 5 || len(s.Bars) != 61 {
		t.Errorf("got %+v", s)
	}
	for _, x := range s.Top {
		if x.Field == "policy" && fmt.Sprint(x.Values) != "[{2 <nil> guest} {1 <nil> no-servers} {1 <nil> none}]" {
			t.Errorf("got %v", x.Values)
		}
	}
	if s := l.Summary(Query{Search: "nothing"}, 0, start); s.Total != 0 || len(s.Bars) == 0 {
		t.Errorf("got %+v", s)
	}
}
