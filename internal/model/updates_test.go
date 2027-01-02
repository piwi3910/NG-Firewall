package model

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestUpdates(t *testing.T) {
	bad := func(u api.Updates) string {
		for _, p := range Validate(Config{Updates: &u}) {
			if p.Path[0] == "updates" {
				return p.Path[1]
			}
		}
		return ""
	}
	restart := Ptr(api.UpdatesAutomaticRestart)
	for want, l := range map[string][]api.Updates{
		"": {
			{}, {Channel: Ptr(api.UpdatesChannelSecurity), CheckTime: Ptr("02:00"), Automatic: restart, InstallTime: Ptr("03:30"), InstallDays: &[]api.UpdatesInstallDays{"sunday"}},
		},
		"channel":     {{Channel: Ptr(api.UpdatesChannel("beta"))}},
		"checkTime":   {{CheckTime: Ptr("2:00")}, {CheckDays: &[]api.UpdatesCheckDays{"monday"}}},
		"checkDays":   {{CheckTime: Ptr("02:00"), CheckDays: &[]api.UpdatesCheckDays{"someday"}}},
		"installTime": {{Automatic: restart}, {InstallTime: Ptr("25:00")}},
		"automatic":   {{Automatic: restart, InstallTime: Ptr("03:30"), Disabled: Ptr(true)}, {Automatic: Ptr(api.UpdatesAutomatic("yes"))}},
		"url":         {{Url: Ptr("example.com")}},
	} {
		for _, u := range l {
			if got := bad(u); got != want {
				t.Errorf("%+v: problem %q instead of %q", u, got, want)
			}
		}
	}
}
