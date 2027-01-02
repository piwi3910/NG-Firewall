package linetest

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// paced writes and reads with about mbit for each connection.
type paced struct {
	r    io.Reader
	mbit int
}

func (p paced) Read(b []byte) (int, error) {
	n, err := p.r.Read(b[:min(len(b), 16<<10)])
	time.Sleep(time.Duration(n*8/p.mbit) * time.Microsecond)
	return n, err
}

func libre(t *testing.T, mbit int, refuse *atomic.Bool) *httptest.Server {
	h := http.NewServeMux()
	h.HandleFunc("/speed/garbage.php", func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		mb, _ := strconv.Atoi(r.FormValue("ckSize"))
		_, _ = io.Copy(w, paced{io.LimitReader(&endless{}, int64(mb)<<20), mbit})
	})
	h.HandleFunc("/speed/empty.php", func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, paced{r.Body, mbit})
	})
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func manager(t *testing.T, c *model.Config) (*Manager, *[]string) {
	m := New(filepath.Join(t.TempDir(), "lines.json"), func() model.Config { return *c })
	said := &[]string{}
	m.publish = func(kind, _, text string) { *said = append(*said, kind+": "+text) }
	return m, said
}

func TestSpeed(t *testing.T) {
	var refuse atomic.Bool
	s := libre(t, 10, &refuse)
	m, _ := manager(t, &model.Config{})
	l := api.InternetLine{Interface: "lo"}
	got := m.test(t.Context(), l, targetOf(s.URL+"/speed/"))
	if got.Error != nil {
		t.Fatal(*got.Error)
	}
	// Six connections of at most 10 Mbit/s each.
	for _, v := range []float64{got.DownloadMbit, got.UploadMbit} {
		if v < 25 || v > 66 {
			t.Errorf("measured %v Mbit/s, want at most 60", v)
		}
	}
	if got.DownloadMilliseconds == nil || got.UploadMilliseconds == nil || got.Server != strings.TrimPrefix(s.URL, "http://") || model.Int(got.Megabytes) == 0 {
		t.Errorf("got %+v", got)
	}
	refuse.Store(true)
	if got = m.test(t.Context(), l, targetOf(s.URL+"/speed")); got.Error == nil || !strings.Contains(*got.Error, "no more tests") {
		t.Errorf("got %+v", got)
	}
	s.Close()
	if got = m.test(t.Context(), l, targetOf(s.URL+"/speed")); got.Error == nil {
		t.Error("a missing server went unnoticed")
	}
}

func TestOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &model.Config{Interfaces: []api.Interface{{Name: "dsl"}}, InternetLines: &[]api.InternetLine{{Interface: "dsl", Test: model.Ptr(api.InternetLineTestNever)}}}
		m, said := manager(t, c)
		var works, second atomic.Bool
		works.Store(true)
		m.ping = func(_ context.Context, iface, address string) (time.Duration, error) {
			if iface == "dsl" && (works.Load() || second.Load() && address == model.LinePingToo) {
				return 20 * time.Millisecond, nil
			}
			return 0, errors.New("no answer")
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan bool)
		go func() { m.Run(ctx); close(done) }()
		time.Sleep(30*time.Minute + time.Second)
		works.Store(false) // only one of the two targets is away
		second.Store(true)
		time.Sleep(time.Minute)
		second.Store(false)
		time.Sleep(6 * time.Second)
		works.Store(true) // too short to count
		time.Sleep(time.Minute)
		if len(*said) > 0 {
			t.Fatalf("said %q", *said)
		}
		works.Store(false)
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		st := m.Status().Lines[0]
		if st.Up || st.Outages != 1 || !strings.HasPrefix((*said)[0], "line-down: The internet line dsl") {
			t.Fatalf("got %+v, said %q", st, *said)
		}
		works.Store(true)
		time.Sleep(time.Minute)
		st = m.Status().Lines[0]
		if !st.Up || *st.Milliseconds != 20 || *st.AvailablePercent < 74 || *st.AvailablePercent > 78 || *st.LossPercent == 0 {
			t.Errorf("got up %v, %v ms, %v %% available, %v %% lost", st.Up, *st.Milliseconds, *st.AvailablePercent, *st.LossPercent)
		}
		if (*said)[1] != "line-up: The internet line dsl works again, after 10 minutes" && (*said)[1] != "line-up: The internet line dsl works again, after 9 minutes" {
			t.Errorf("said %q", *said)
		}
		works.Store(false)
		time.Sleep(time.Minute)
		cancel()
		<-done
		// After a restart nobody knows how it went on.
		n := New(m.path, m.config)
		if o := n.Status().Outages; len(o) != 2 || o[0].End == nil {
			t.Errorf("got %+v", o)
		}
	})
}

func TestSlow(t *testing.T) {
	c := &model.Config{}
	m, said := manager(t, c)
	l := api.InternetLine{Interface: "dsl", DownloadMbit: model.Ptr(1000), UploadMbit: model.Ptr(100)}
	done := func(down, up float64, busy bool, s *api.Shaping) {
		m.finish(l, api.SpeedTest{Interface: "dsl", Time: time.Now(), DownloadMbit: down, UploadMbit: up, Busy: busy}, s)
	}
	shaped := &api.Shaping{DownloadMbit: 500, UploadMbit: 95}
	done(480, 90, false, shaped) // the limit is ours
	done(300, 90, true, nil)     // others used the line
	done(300, 90, false, nil)
	done(950, 90, false, nil)
	done(950, 50, false, nil)
	if len(*said) > 0 {
		t.Fatalf("said %q", *said)
	}
	done(950, 50, false, nil)
	done(950, 50, false, nil) // told once
	done(950, 95, false, nil)
	want := "line-slow: The internet line dsl is slow: it sends with 50 instead of 100 Mbit/s|line-fast: The internet line dsl is as fast as it should be again"
	if got := strings.Join(*said, "|"); got != want {
		t.Errorf("said %s", got)
	}
	done(300, 90, true, nil)
	if got, ok := m.Last("dsl"); !ok || got.UploadMbit != 95 {
		t.Errorf("last is %+v", got)
	}
}

func TestNext(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	at := func(s string) time.Time {
		t, _ := time.ParseInLocation("2006-01-02 15:04", s, zone)
		return t
	}
	for _, x := range []struct {
		test      api.InternetLineTest
		time      string
		now, want string
	}{
		{api.InternetLineTestDaily, "04:30", "2026-12-31 04:29", "2026-12-31 04:30"},
		{api.InternetLineTestDaily, "04:30", "2026-12-31 04:30", "2027-01-01 04:30"},
		{api.InternetLineTestDaily, "04:30", "2027-03-27 12:00", "2027-03-28 04:30"}, // the clock changes
		{api.InternetLineTestSixHourly, "22:15", "2026-12-31 05:00", "2026-12-31 10:15"},
		{api.InternetLineTestSixHourly, "04:15", "2026-12-31 23:00", "2027-01-01 04:15"},
		{api.InternetLineTestHourly, "04:15", "2026-12-31 12:20", "2026-12-31 13:15"},
	} {
		l := api.InternetLine{Interface: "dsl", Test: &x.test, Time: &x.time}
		if got := next(model.Config{}, l, at(x.now), ""); !got.Equal(at(x.want)) {
			t.Errorf("%s from %s at %s: got %s, want %s", x.test, x.time, x.now, got, x.want)
		}
	}
	got := next(model.Config{}, api.InternetLine{Interface: "dsl"}, at("2026-12-31 12:00"), "x")
	if h := got.Hour(); h < 1 || h > 4 {
		t.Errorf("the usual time is %s, want one in the night", got)
	}
	c := model.Config{System: api.System{Timezone: model.Ptr("Europe/Berlin")}, TimeRanges: &[]api.TimeRange{{Name: "first", Periods: []api.TimePeriod{{Name: "x", MonthDays: &[]string{"1"}, Start: model.Ptr("20:00"), End: model.Ptr("04:00")}}}}}
	for now, want := range map[string]string{"2026-12-31 12:00": "2027-01-01 20:00", "2027-01-01 20:00": "2027-01-02 02:00", "2027-01-02 02:00": "2027-02-01 20:00"} {
		if got := next(c, api.InternetLine{Interface: "dsl", Test: model.Ptr(api.InternetLineTestSixHourly), During: &[]string{"first"}}, at(now), "x"); !got.Equal(at(want)) {
			t.Errorf("in a time range at %s: got %s, want %s", now, got, want)
		}
	}
}

func TestResultsFollowTheName(t *testing.T) {
	m := New(filepath.Join(t.TempDir(), "lines.json"), func() model.Config { return model.Config{} })
	m.state.Lines["ppp0"] = &record{Tests: []api.SpeedTest{{Interface: "ppp0"}}, Outages: []api.LineOutage{{Interface: "ppp0"}}}
	m.Renamed([]model.Renamed{{Collection: "interfaces", From: "ppp0", To: "fibre"}})
	if r := m.state.Lines["fibre"]; r == nil || r.Tests[0].Interface != "fibre" || r.Outages[0].Interface != "fibre" {
		t.Errorf("%+v", r)
	}
}
