package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestShowTimeRanges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := engine.FirstConfig([]string{"eth0", "eth1"})
		c.TimeRanges = &[]api.TimeRange{
			{Name: "patch", Periods: []api.TimePeriod{{Name: "x", Days: &[]api.TimePeriodDays{"friday"}, Weeks: &[]api.TimePeriodWeeks{"third"}, Start: model.Ptr("22:00"), End: model.Ptr("02:00")}}},
			{Name: "past", Periods: []api.TimePeriod{{Name: "x", Dates: &[]string{"2020-01-01"}}}},
		}
		_ = json.NewEncoder(w).Encode(c)
	}))
	defer srv.Close()
	client, err := api.NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := (&CLI{Client: client, Out: &out}).showTimeRanges(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); strings.Count(s, "Fri ") != 3 || strings.Count(s, "Sat ") != 3 || !strings.Contains(s, "never again") {
		t.Errorf("got\n%s", s)
	}
}
