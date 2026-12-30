package model

import (
	"net/netip"
	"net/url"
	"regexp"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// Defaults of the assistant.
const (
	AssistantModel       = "claude-opus-5-6"
	AssistantDailyTokens = 1_000_000
)

var modelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}$`)

// Assistant returns the settings of the assistant, with defaults filled in.
func Assistant(c Config) api.Assistant {
	var a api.Assistant
	if c.Assistant != nil {
		a = *c.Assistant
	}
	if Str(a.Model) == "" {
		a.Model = Ptr(AssistantModel)
	}
	if a.DailyTokens == nil {
		a.DailyTokens = Ptr(AssistantDailyTokens)
	}
	return a
}

// safeService accepts https, and http only to this machine, because the key
// and parts of the configuration go there.
func safeService(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && err == nil && ip.IsLoopback()
}

func (v *checker) assistant() {
	if v.c.Assistant == nil {
		return
	}
	a := *v.c.Assistant
	p := func(f string) []string { return at("assistant", f) }
	if Bool(a.Enabled) && Str(a.ApiKey) == "" {
		v.add(p("apiKey"), "The assistant needs a key for the Claude API. Make one at https://platform.claude.com")
	}
	if m := Str(a.Model); m != "" && !modelRE.MatchString(m) {
		v.add(p("model"), "%q is not the name of a model", m)
	}
	if u := Str(a.Url); u != "" && !safeService(u) {
		v.add(p("url"), "Give an address that starts with https://, because the key goes there")
	}
	within(v, p("checkHours"), a.CheckHours, 1, 720)
	within(v, p("dailyTokens"), a.DailyTokens, 10_000, 100_000_000)
}
