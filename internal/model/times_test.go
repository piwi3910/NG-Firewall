package model

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestTimesOfTheMonth(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	friday, saturday := &[]api.TimePeriodDays{"friday"}, &[]api.TimePeriodDays{"saturday", "sunday"}
	for name, x := range map[string]struct {
		p    api.TimePeriod
		want string
	}{
		"every third Friday":           {api.TimePeriod{Days: friday, Weeks: &[]api.TimePeriodWeeks{"third"}}, "01-15 02-19 03-19"},
		"the last Friday":              {api.TimePeriod{Days: friday, Weeks: &[]api.TimePeriodWeeks{"last"}}, "01-29 02-26 03-26"},
		"the first weekend days":       {api.TimePeriod{Days: saturday, Weeks: &[]api.TimePeriodWeeks{"first"}, Start: Ptr("08:00")}, "01-02 01-03 02-06"},
		"the fifteenth":                {api.TimePeriod{MonthDays: &[]string{"15"}}, "01-15 02-15 03-15"},
		"months without a 31st":        {api.TimePeriod{MonthDays: &[]string{"31"}}, "01-31 03-31 05-31"},
		"the last day":                 {api.TimePeriod{MonthDays: &[]string{"last"}}, "01-31 02-28 03-31"},
		"a day that comes once a year": {api.TimePeriod{MonthDays: &[]string{"25"}, Months: &[]api.TimePeriodMonths{"december"}}, "12-25 12-25 12-25"},
		"Friday the thirteenth":        {api.TimePeriod{Days: friday, MonthDays: &[]string{"13"}}, "08-13 10-13 04-13"},
		"a leap day":                   {api.TimePeriod{MonthDays: &[]string{"29"}, Months: &[]api.TimePeriodMonths{"february"}}, "02-29"},
		"dates":                        {api.TimePeriod{Dates: &[]string{"2027-03-19", "2026-12-31", "2027-01-20"}}, "01-20 03-19"},
	} {
		x.p.Name = "x"
		c := Config{TimeRanges: &[]api.TimeRange{{Name: "r", Periods: []api.TimePeriod{x.p}}}}
		var got []string
		for _, w := range Ahead(c, []string{"r"}, now, 3) {
			got = append(got, w.From.Format("01-02"))
		}
		if s := strings.Join(got, " "); s != x.want {
			t.Errorf("%s: %s, want %s", name, s, x.want)
		}
	}
}

func TestTimeRangesAreChecked(t *testing.T) {
	friday := &[]api.TimePeriodDays{"friday"}
	third := &[]api.TimePeriodWeeks{"third"}
	for want, p := range map[string]api.TimePeriod{
		"":           {Days: friday, Weeks: third},
		"days":       {Weeks: third},
		"weeks":      {Days: friday, Weeks: third, MonthDays: &[]string{"3"}},
		"dates":      {Days: friday, Dates: &[]string{"2027-03-19"}},
		"dates ":     {Dates: &[]string{"2027-02-30"}},
		"monthDays":  {MonthDays: &[]string{"31"}, Months: &[]api.TimePeriodMonths{"april", "june"}},
		"monthDays ": {MonthDays: &[]string{"032"}},
		"dates  ":    {Dates: &[]string{}},
		"months":     {Months: &[]api.TimePeriodMonths{"mars"}},
	} {
		p.Name = "x"
		c := Config{TimeRanges: &[]api.TimeRange{{Name: "r", Periods: []api.TimePeriod{p}}}}
		var got []string
		for _, x := range Validate(c) {
			if x.Path[0] == "timeRanges" {
				got = append(got, x.Path[len(x.Path)-1])
			}
		}
		if want = strings.TrimSpace(want); want == "" && len(got) > 0 || want != "" && !slices.Equal(got, []string{want}) {
			t.Errorf("%+v: problems with %v, want %q", p, got, want)
		}
	}
}

func TestEverythingWithTimesKnowsItsRanges(t *testing.T) {
	use := &[]string{"gone"}
	c := Config{
		Alerts: &[]api.AlertTarget{{Name: "a", During: use}}, NotificationRules: &[]api.NotificationRule{{Name: "n", During: use}},
		Schedules: &[]api.Schedule{{Name: "s", During: use}}, InternetLines: &[]api.InternetLine{{Interface: "eth0", During: use}},
		Updates: &api.Updates{CheckDuring: use, InstallDuring: use}, Reporting: &api.Reporting{During: use},
	}
	missing := func() (n int) {
		for _, p := range Validate(c) {
			if strings.Contains(strings.Join(p.Path, "."), "uring") {
				n++
			}
		}
		return n
	}
	if n := missing(); n != 7 {
		t.Errorf("%d settings miss their time range, want 7", n)
	}
	c.TimeRanges = &[]api.TimeRange{{Name: "gone", Periods: []api.TimePeriod{{Name: "x"}}}}
	if n := missing(); n != 2 { // the schedule and the report
		t.Errorf("%d settings wait for a range that never begins, want 2", n)
	}
}
