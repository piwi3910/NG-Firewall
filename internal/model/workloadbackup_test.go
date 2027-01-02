package model

import (
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func backedUp(change func(w *api.WorkloadBackup, s *api.WorkloadBackupSchedule)) Config {
	s := api.WorkloadBackupSchedule{Name: "nightly", Destination: "nas", Time: Ptr("02:30")}
	w := api.WorkloadBackup{Password: Ptr("a long password"), Destinations: &[]api.BackupPlace{{Name: "nas", Type: api.BackupPlaceTypeSmb, Server: Ptr("192.168.1.20"), Share: Ptr("b"), Username: Ptr("u"), Password: Ptr("p")}}}
	if change != nil {
		change(&w, &s)
	}
	w.Schedules = &[]api.WorkloadBackupSchedule{s}
	return Config{System: api.System{Hostname: "fw"}, WorkloadBackup: &w}
}

func TestWorkloadBackupSettings(t *testing.T) {
	for want, change := range map[string]func(w *api.WorkloadBackup, s *api.WorkloadBackupSchedule){
		"":                                  nil,
		"password":                          func(w *api.WorkloadBackup, _ *api.WorkloadBackupSchedule) { w.Password = nil },
		"password ":                         func(w *api.WorkloadBackup, _ *api.WorkloadBackupSchedule) { w.Password = Ptr("short") },
		"destinations/nas/share":            func(w *api.WorkloadBackup, _ *api.WorkloadBackupSchedule) { (*w.Destinations)[0].Share = nil },
		"destinations/nas/keep":             func(w *api.WorkloadBackup, _ *api.WorkloadBackupSchedule) { (*w.Destinations)[0].Keep = Ptr(3) },
		"schedules/nightly/destination":     func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) { s.Destination = "" },
		"schedules/nightly/destination ":    func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) { s.Destination = "other" },
		"schedules/nightly/containers":      func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) { s.Containers = &[]string{"gone"} },
		"schedules/nightly/virtualMachines": func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) { s.VirtualMachines = &[]string{"gone"} },
		"schedules/nightly/time":            func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) { s.Time = nil },
		"schedules/nightly/time ":           func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) { s.Time = Ptr("25:00") },
		"schedules/nightly/keep":            func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) { s.Keep = Ptr(0) },
	} {
		c := backedUp(change)
		Normalize(&c)
		var got []string
		for _, p := range Validate(c) {
			if p.Path[0] == "workloadBackup" {
				got = append(got, strings.Join(p.Path[1:], "/"))
			}
		}
		if strings.Join(got, ",") != strings.TrimSpace(want) {
			t.Errorf("problems at %q, not at %q", got, want)
		}
	}
}

func TestNextWorkloadBackup(t *testing.T) {
	now := time.Date(2027, 1, 1, 3, 0, 0, 0, time.UTC) // a Friday
	next := func(change func(w *api.WorkloadBackup, s *api.WorkloadBackupSchedule)) string {
		c := backedUp(change)
		c.System.Timezone = Ptr("UTC")
		x := NextWorkloadBackup(c, WorkloadSchedules(c)[0], now)
		if x.IsZero() {
			return ""
		}
		return x.Format("Mon 2 15:04")
	}
	for want, change := range map[string]func(w *api.WorkloadBackup, s *api.WorkloadBackupSchedule){
		"Sat 2 02:30": nil,
		"Sun 3 02:30": func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) {
			s.Days = &[]api.WorkloadBackupScheduleDays{"sunday"}
		},
		"": func(_ *api.WorkloadBackup, s *api.WorkloadBackupSchedule) { s.Disabled = Ptr(true) },
	} {
		if got := next(change); got != want {
			t.Errorf("%q, not %q", got, want)
		}
	}
	if got := next(func(w *api.WorkloadBackup, _ *api.WorkloadBackupSchedule) { w.Disabled = Ptr(true) }); got != "" {
		t.Errorf("%q while backups are off", got)
	}
}
