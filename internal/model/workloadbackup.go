package model

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// keptWorkloads is how many backups of a schedule stay when it does not say.
const keptWorkloads = 14

// WorkloadDestinations lists the places that take backups of containers and machines.
func WorkloadDestinations(c Config) []api.BackupPlace {
	if c.WorkloadBackup == nil {
		return nil
	}
	return List(c.WorkloadBackup.Destinations)
}

// WorkloadSchedules lists when containers and machines are backed up.
func WorkloadSchedules(c Config) []api.WorkloadBackupSchedule {
	if c.WorkloadBackup == nil {
		return nil
	}
	return List(c.WorkloadBackup.Schedules)
}

// BacksUpWorkloads reports whether Velero runs. It does without a schedule too, because one
// may want to restore something.
func BacksUpWorkloads(c Config) bool {
	return c.WorkloadBackup != nil && !Bool(c.WorkloadBackup.Disabled) &&
		slices.ContainsFunc(WorkloadDestinations(c), func(b api.BackupPlace) bool { return !Bool(b.Disabled) })
}

// KeptWorkloads is how many backups of s stay.
func KeptWorkloads(s api.WorkloadBackupSchedule) int { return cmp.Or(Int(s.Keep), keptWorkloads) }

// Chosen returns the containers and machines of c that s names, or all.
func Chosen(c Config, s api.WorkloadBackupSchedule) (containers []api.Container, machines []api.VirtualMachine) {
	all := len(List(s.Containers))+len(List(s.VirtualMachines)) == 0
	for _, x := range Containers(c) {
		if all || slices.Contains(List(s.Containers), x.Name) {
			containers = append(containers, x)
		}
	}
	for _, x := range Machines(c) {
		if all || slices.Contains(List(s.VirtualMachines), x.Name) {
			machines = append(machines, x)
		}
	}
	return containers, machines
}

// Due tells whether something with these times runs in the minute that starts at t: every
// so many minutes, at a time, or when a time range begins. t is in the time zone of c.
func Due[D ~string](c Config, days *[]D, clock *string, during *[]string, every int, t time.Time) bool {
	if d := List(days); len(d) > 0 && !slices.Contains(d, D(strings.ToLower(t.Weekday().String()))) {
		return false
	}
	if l := List(during); len(l) > 0 {
		w, _ := Around(c, l, t)
		if !w.Within(t) {
			return false
		}
		if every == 0 && Str(clock) == "" {
			return w.From.Equal(t)
		}
	}
	if every > 0 {
		return (t.Hour()*60+t.Minute())%every == 0
	}
	return Str(clock) == t.Format("15:04")
}

// NextWorkloadBackup is when s runs next, or zero.
func NextWorkloadBackup(c Config, s api.WorkloadBackupSchedule, now time.Time) time.Time {
	if Bool(s.Disabled) || !BacksUpWorkloads(c) {
		return time.Time{}
	}
	now = now.In(Location(c))
	if Str(s.Time) == "" {
		for _, w := range Ahead(c, List(s.During), now, 50) {
			if w.From.After(now) && Due(c, s.Days, s.Time, s.During, 0, w.From) {
				return w.From
			}
		}
		return time.Time{}
	}
	at, err := time.Parse("15:04", *s.Time)
	if err != nil {
		return time.Time{}
	}
	for d := range 366 {
		t := time.Date(now.Year(), now.Month(), now.Day()+d, at.Hour(), at.Minute(), 0, 0, now.Location())
		if t.After(now) && Due(c, s.Days, s.Time, s.During, 0, t) {
			return t
		}
	}
	return time.Time{}
}

func (v *checker) workloadBackup() {
	if v.c.WorkloadBackup == nil {
		return
	}
	w := *v.c.WorkloadBackup
	here := func(p ...string) []string { return append(at("workloadBackup"), p...) }
	places := map[string]api.BackupPlace{}
	for _, b := range List(w.Destinations) {
		p := func(f string) []string { return here("destinations", b.Name, f) }
		if _, twice := places[b.Name]; twice || !nameRE.MatchString(b.Name) {
			v.add(p("name"), "Give each destination its own name. %s", nameRule)
		}
		places[b.Name] = b
		v.outside(b, p, "on the page VM and pod backup, or with sign-in workload-backup "+b.Name)
		for f, set := range map[string]bool{"filePassword": b.FilePassword != nil, "encrypt": b.Encrypt != nil, "keep": b.Keep != nil} {
			if set {
				v.add(p(f), "This is not for backups of containers and virtual machines. They have one password for all, and schedules say how many to keep")
			}
		}
	}
	if p := Str(w.Password); p != "" && len(p) < ShortestFilePassword || p == "" && len(places) > 0 {
		v.add(here("password"), "Choose a password of at least %d characters for the backups. You need it to use them on another firewall", ShortestFilePassword)
	}
	containers, machines, seen := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, x := range Containers(v.c) {
		containers[x.Name] = true
	}
	for _, x := range Machines(v.c) {
		machines[x.Name] = true
	}
	for _, s := range List(w.Schedules) {
		p := func(f string) []string { return here("schedules", s.Name, f) }
		if seen[s.Name] || !nameRE.MatchString(s.Name) {
			v.add(p("name"), "Give each schedule its own name. %s", nameRule)
		}
		seen[s.Name] = true
		if s.Destination == "" {
			v.add(p("destination"), "Choose where the backups go")
		} else {
			refs(v, places, "destination", []string{s.Destination}, p("destination"))
		}
		refs(v, containers, "container", List(s.Containers), p("containers"))
		refs(v, machines, "virtual machine", List(s.VirtualMachines), p("virtualMachines"))
		days(v, p("days"), List(s.Days))
		if t := Str(s.Time); t != "" {
			v.clock(p("time"), t)
		} else if len(List(s.During)) == 0 {
			v.add(p("time"), "Set a time or a time range")
		}
		within(v, p("keep"), s.Keep, 1, 1000)
	}
}
