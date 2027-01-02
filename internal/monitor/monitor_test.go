package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func config() model.Config {
	return model.Config{
		Monitors: &[]api.Monitor{{Name: "isp", Type: api.MonitorTypePing, Target: "192.0.2.1", OnDown: &[]string{"tell"}, OnUp: &[]string{"tell"}}},
		Actions:  &[]api.Action{{Name: "tell", Type: api.ActionTypeAlert, Text: model.Ptr("Call the provider")}},
		Routes:   []api.Route{{Destination: "0.0.0.0/0", Gateway: "192.0.2.1", Monitor: model.Ptr("isp")}},
	}
}

func TestStateChangesAfterSeveralResultsInARow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []events.Event
		events.Subscribe(func(e events.Event) { got = append(got, e) })
		var broken atomic.Bool
		var routes atomic.Int32
		m := New(false)
		m.test = func(context.Context, api.Monitor) error {
			if broken.Load() {
				return errors.New("no answer")
			}
			return nil
		}
		m.Running(config())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go m.Run(ctx, nil, func() { routes.Add(1) })
		time.Sleep(15 * time.Second)
		if s := m.Status(); !s[0].Up || !s[0].Tested {
			t.Fatalf("got %+v", s)
		}
		broken.Store(true)
		time.Sleep(20 * time.Second)
		if m.Down("isp") {
			t.Fatal("down after two failures")
		}
		time.Sleep(10 * time.Second)
		if !m.Down("isp") || routes.Load() != 1 {
			t.Fatal("not down after three failures")
		}
		// A commit that changes something else keeps the state.
		c := config()
		c.System.Hostname = "edge"
		m.Running(c)
		if !m.Down("isp") {
			t.Fatal("a commit lost the state")
		}
		broken.Store(false)
		time.Sleep(30 * time.Second)
		if m.Down("isp") || routes.Load() != 2 {
			t.Fatal("not up again")
		}
		var kinds []string
		for _, e := range got {
			kinds = append(kinds, e.Kind)
		}
		if !slices.Equal(kinds, []string{"monitor-down", "monitor-up"}) || !strings.HasSuffix(got[0].Text, "Call the provider") {
			t.Errorf("got %+v", got)
		}
		cancel()
		synctest.Wait()
	})
}

func TestDue(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s) // a Wednesday
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	nightly := api.Schedule{Time: model.Ptr("04:30"), Days: &[]api.ScheduleDays{api.ScheduleDaysWednesday}}
	often := api.Schedule{EveryMinutes: model.Ptr(90)}
	// Every third Friday in the night, and a weekend that is two days in a row.
	cfg := model.Config{TimeRanges: &[]api.TimeRange{
		{Name: "patch", Periods: []api.TimePeriod{{Name: "x", Days: &[]api.TimePeriodDays{"friday"}, Weeks: &[]api.TimePeriodWeeks{"third"}, Start: model.Ptr("22:00"), End: model.Ptr("02:00")}}},
		{Name: "weekend", Periods: []api.TimePeriod{{Name: "x", Days: &[]api.TimePeriodDays{"saturday", "sunday"}}}},
	}}
	begins := api.Schedule{During: &[]string{"patch"}}
	weekend := api.Schedule{During: &[]string{"weekend"}}
	repeats := api.Schedule{During: &[]string{"patch"}, EveryMinutes: model.Ptr(60)}
	for _, c := range []struct {
		s    api.Schedule
		t    string
		want bool
	}{
		{nightly, "2026-12-30 04:30", true},
		{nightly, "2026-12-30 04:31", false},
		{nightly, "2026-12-31 04:30", false},
		{often, "2026-12-30 00:00", true},
		{often, "2026-12-30 03:00", true},
		{often, "2026-12-30 02:00", false},
		{begins, "2027-01-15 22:00", true},
		{begins, "2027-01-15 22:01", false},
		{begins, "2027-01-22 22:00", false},
		{weekend, "2027-01-02 00:00", true},
		{weekend, "2027-01-03 00:00", false}, // it goes on
		{repeats, "2027-01-16 01:00", true},
		{repeats, "2027-01-16 02:00", false},
		{repeats, "2027-01-15 21:00", false},
		{api.Schedule{EveryMinutes: model.Ptr(1), Disabled: model.Ptr(true)}, "2026-12-30 00:00", false},
	} {
		if got := due(cfg, c.s, at(c.t)); got != c.want {
			t.Errorf("%+v at %s: got %v", c.s, c.t, got)
		}
	}
}

func TestWebhook(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	m := New(false)
	a := api.Action{Name: "chat", Type: api.ActionTypeWebhook, Url: model.Ptr(srv.URL + "/s3cret")}
	if err := m.do(t.Context(), a, "edge", "monitor-down", "isp", "Monitor isp is down"); err != nil {
		t.Fatal(err)
	}
	if got["text"] != "edge: Monitor isp is down" || got["kind"] != "monitor-down" {
		t.Errorf("got %v", got)
	}
	srv.Close()
	if err := m.do(t.Context(), a, "edge", "monitor-down", "isp", ""); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("the error must not show the address: %v", err)
	}
}

func TestChangingAMonitorThatIsDownReturnsTheRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var routes atomic.Int32
		m := New(false)
		m.test = func(context.Context, api.Monitor) error { return errors.New("no answer") }
		m.Running(config())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go m.Run(ctx, nil, func() { routes.Add(1) })
		time.Sleep(35 * time.Second)
		if !m.Down("isp") || routes.Load() != 1 {
			t.Fatal("not down")
		}
		c := config()
		(*c.Monitors)[0].Target = "192.0.2.2"
		m.Running(c)
		synctest.Wait()
		if m.Down("isp") || routes.Load() != 2 {
			t.Fatalf("the route was not made again, %d calls", routes.Load())
		}
	})
}

func TestTheOtherMemberOfAClusterTests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var got []events.Event
		events.Subscribe(func(e events.Event) { got = append(got, e) })
		var here atomic.Bool
		var routes, tests atomic.Int32
		m := New(false)
		m.Active = func(string) bool { return here.Load() }
		m.test = func(context.Context, api.Monitor) error { tests.Add(1); return errors.New("no answer") }
		m.Running(config())
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go m.Run(ctx, nil, func() { routes.Add(1) })
		time.Sleep(time.Minute)
		m.Adopt(map[string]bool{"isp": true, "unknown": true})
		m.Adopt(map[string]bool{"isp": true})
		if !m.Down("isp") || tests.Load() != 0 || routes.Load() != 1 || len(got) != 0 || len(m.Results()) != 0 {
			t.Errorf("down %v, %d tests, %d changes of routes, events %v", m.Down("isp"), tests.Load(), routes.Load(), got)
		}
		// This firewall takes over and goes on with what it was told.
		here.Store(true)
		time.Sleep(time.Minute)
		m.Adopt(map[string]bool{"isp": false})
		if !m.Down("isp") || tests.Load() == 0 || routes.Load() != 1 || !m.Results()["isp"] {
			t.Errorf("down %v after %d tests", m.Down("isp"), tests.Load())
		}
	})
}
