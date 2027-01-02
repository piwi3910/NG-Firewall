package model

import (
	"net/url"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// updates checks where new software comes from, and when.
func (v *checker) updates() {
	u := v.c.Updates
	if u == nil {
		return
	}
	p := func(f string) []string { return at("updates", f) }
	if s := Str(u.Url); s != "" {
		if x, err := url.Parse(s); err != nil || x.Host == "" || x.Scheme != "https" && x.Scheme != "http" {
			v.add(p("url"), "Enter a web address that starts with https://")
		}
	}
	switch c := zero(u.Channel); c {
	case "", api.UpdatesChannelReleases, api.UpdatesChannelMajor, api.UpdatesChannelSecurity, api.UpdatesChannelNightly:
	default:
		v.add(p("channel"), "%q is not a channel. Use releases, major, security or nightly", c)
	}
	days(v, p("checkDays"), List(u.CheckDays))
	days(v, p("installDays"), List(u.InstallDays))
	if t := Str(u.CheckTime); t != "" {
		v.clock(p("checkTime"), t)
	} else if len(List(u.CheckDays)) > 0 {
		v.add(p("checkTime"), "Enter the time to look on these days, such as 02:00")
	}
	if t := Str(u.InstallTime); t != "" {
		v.clock(p("installTime"), t)
	}
	if len(List(u.CheckDuring)) > 0 && Str(u.CheckTime) != "" {
		v.add(p("checkDuring"), "Set a time or a time range, not both")
	}
	if len(List(u.InstallDuring)) > 0 && (Str(u.InstallTime) != "" || len(List(u.InstallDays)) > 0) {
		v.add(p("installDuring"), "Set a time or a time range, not both")
	}
	switch a := zero(u.Automatic); a {
	case "":
	case api.UpdatesAutomaticInstall, api.UpdatesAutomaticRestart:
		if Str(u.InstallTime) == "" && len(List(u.InstallDuring)) == 0 {
			v.add(p("installTime"), "Enter when to install, such as 03:30, or choose a time range")
		}
		if Bool(u.Disabled) {
			v.add(p("automatic"), "The firewall can only install by itself if it may look for newer versions")
		}
	default:
		v.add(p("automatic"), "%q is not possible. Use install or restart", a)
	}
}

func zero[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}
