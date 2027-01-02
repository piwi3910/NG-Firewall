package model

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// AssistantDailyTokens is the limit when none is set, except for a program on
// the own network, which costs nothing.
const AssistantDailyTokens = 1_000_000

var modelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$`)

// ModelName reports whether s can be the name of a language model.
func ModelName(s string) bool { return modelRE.MatchString(s) }

// Assistant returns the settings of the assistant, with defaults filled in.
// Without DailyTokens there is no limit.
func Assistant(c Config) api.Assistant {
	var a api.Assistant
	if c.Assistant != nil {
		a = *c.Assistant
	}
	if a.Model == nil {
		a.Model = Ptr("")
	}
	if a.DailyTokens == nil && !ownMachine(c, Str(a.Url)) {
		a.DailyTokens = Ptr(AssistantDailyTokens)
	}
	return a
}

// ownMachine reports whether the address is of another machine on an own
// network. The AI gateway of the firewall does not count, because it can pass
// questions on to services that cost money. Its port tells, as the firewall can
// have addresses that the configuration does not know.
func ownMachine(c Config, s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if g, on := AiGateway(c); on && strings.TrimLeft(u.Port(), "0") == strconv.Itoa(*g.Port) {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.IsPrivate()
}

// ServiceBase returns the address of a service without the part that people
// copy along from its examples.
func ServiceBase(s string) string {
	return strings.TrimRight(strings.TrimSuffix(strings.TrimRight(s, "/"), "/chat/completions"), "/")
}

// SafeService accepts https, and http only to an address on an own network,
// because the key and parts of the configuration go there. A name does not
// say where it leads, so it needs https.
func SafeService(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && err == nil && (ip.IsLoopback() || ip.IsPrivate())
}

// convertAssistant gives settings from when only the service of Anthropic was
// possible the address of that service. Its keys can be recognised.
func convertAssistant(c *Config) {
	if c.Assistant == nil || !strings.HasPrefix(Str(c.Assistant.ApiKey), "sk-ant-") {
		return
	}
	a := *c.Assistant
	if u := ServiceBase(Str(a.Url)); u != "" && u != "https://api.anthropic.com" {
		return
	}
	a.Url = Ptr("https://api.anthropic.com/v1")
	if Str(a.Model) == "" {
		a.Model = Ptr("claude-opus-5-6")
	}
	c.Assistant = &a
}

func (v *checker) assistant() {
	if v.c.Assistant == nil {
		return
	}
	a := *v.c.Assistant
	p := func(f string) []string { return at("assistant", f) }
	if Bool(a.Enabled) && Str(a.Url) == "" {
		v.add(p("url"), "The assistant needs the address of a service, such as https://api.openai.com/v1")
	}
	if Bool(a.Enabled) && Str(a.Model) == "" {
		v.add(p("model"), "Enter the name of a model of the service")
	}
	if m := Str(a.Model); m != "" && !ModelName(m) {
		v.add(p("model"), "%q is not the name of a model", m)
	}
	if u := Str(a.Url); u != "" && !SafeService(u) {
		v.add(p("url"), "Give an address that starts with https://, because the key and parts of the configuration go there. http:// works only with an IP address on your own network")
	}
	within(v, p("checkHours"), a.CheckHours, 1, 720)
	within(v, p("dailyTokens"), a.DailyTokens, 10_000, 100_000_000)
}
