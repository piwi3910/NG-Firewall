package model

import (
	"cmp"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// RestartsOnHang reports whether the machine starts again when it hangs, and
// after how many seconds.
func RestartsOnHang(c Config) (seconds int, on bool) {
	if c.Watchdog == nil || !Bool(c.Watchdog.RestartOnHang) {
		return 0, false
	}
	return cmp.Or(Int(c.Watchdog.HangSeconds), 60), true
}

// WatchdogRules lists the rules of the watchdog.
func WatchdogRules(c Config) []api.WatchdogRule {
	if c.Watchdog == nil {
		return nil
	}
	return List(c.Watchdog.Rules)
}

// WatchdogTest is what a rule with a target tests, written as a monitor. Other
// rules have none.
func WatchdogTest(r api.WatchdogRule) (api.Monitor, bool) {
	switch r.Check {
	case api.WatchdogRuleCheckPing, api.WatchdogRuleCheckTcp, api.WatchdogRuleCheckHttp, api.WatchdogRuleCheckDns:
		return api.Monitor{Name: r.Name, Type: api.MonitorType(r.Check), Target: Str(r.Target), Port: r.Port, Interface: r.Interface}, true
	}
	return api.Monitor{}, false
}

// WatchdogContainer is the container that a rule restarts.
func WatchdogContainer(r api.WatchdogRule) string {
	return cmp.Or(Str(r.RestartContainer), Str(r.Container))
}

// WatchdogModule is the module that a rule restarts.
func WatchdogModule(r api.WatchdogRule) string {
	var own, seen string
	if r.RestartModule != nil {
		own = string(*r.RestartModule)
	}
	if r.Module != nil {
		seen = string(*r.Module)
	}
	return cmp.Or(own, seen)
}

func (v *checker) watchdog() {
	if v.c.Watchdog == nil {
		return
	}
	w := *v.c.Watchdog
	within(v, at("watchdog", "hangSeconds"), w.HangSeconds, 30, 600)
	within(v, at("watchdog", "restartsPerDay"), w.RestartsPerDay, 1, 24)
	ifaces := byName(v.c.Interfaces, func(i api.Interface) string { return i.Name })
	containers := byName(Containers(v.c), func(x api.Container) string { return x.Name })
	monitors := byName(List(v.c.Monitors), func(m api.Monitor) string { return m.Name })
	actions := byName(List(v.c.Actions), func(a api.Action) string { return a.Name })
	rules := List(w.Rules)
	seen := map[string]bool{}
	for _, r := range rules {
		p := func(f string) []string { return at("watchdog", "rules", r.Name, f) }
		if !nameRE.MatchString(r.Name) {
			v.add(p("name"), "%s", nameRule)
		}
		if seen[r.Name] {
			v.add(p("name"), "%q is used twice", r.Name)
		}
		seen[r.Name] = true

		container := r.Check == api.WatchdogRuleCheckContainer
		switch r.Check {
		case api.WatchdogRuleCheckMonitor:
			if Str(r.Monitor) == "" {
				v.add(p("monitor"), "Choose the monitor to follow")
			} else {
				ref(v, monitors, "monitor", *r.Monitor, p("monitor"))
			}
		case api.WatchdogRuleCheckContainer:
			if Str(r.Container) == "" {
				v.add(p("container"), "Choose the container to look at")
			} else {
				ref(v, containers, "container", *r.Container, p("container"))
			}
			within(v, p("port"), r.Port, 1, 65535)
			if u := Str(r.Path); u != "" && (!strings.HasPrefix(u, "/") || strings.ContainsFunc(u, func(c rune) bool { return c <= ' ' || c > '~' }) || len(u) > 500) {
				v.add(p("path"), "Start the page with /, without spaces, such as /health")
			} else if u != "" && r.Port == nil {
				v.add(p("port"), "Give the port on which the container answers")
			}
		case api.WatchdogRuleCheckModule:
			if r.Module == nil || !r.Module.Valid() {
				v.add(p("module"), "Choose platform, ips, antivirus, dns-filter or ai-gateway")
			}
		default:
			if m, ok := WatchdogTest(r); ok {
				v.test(p, m, ifaces)
			} else {
				v.add(p("check"), "%q is not something to look at", r.Check)
			}
		}
		if !container && Str(r.Path) != "" {
			v.add(p("path"), "Only a container has a page here. For http, write it in the target")
		}
		within(v, p("intervalSeconds"), r.IntervalSeconds, 2, 86400)
		within(v, p("failures"), r.Failures, 1, 100)
		within(v, p("attempts"), r.Attempts, 1, 20)
		within(v, p("waitSeconds"), r.WaitSeconds, 10, 3600)

		switch r.Action {
		case api.WatchdogRuleActionRestartInterface:
			if Str(r.RestartInterface) == "" {
				v.add(p("restartInterface"), "Choose the interface to restart")
			} else {
				ref(v, ifaces, "interface", *r.RestartInterface, p("restartInterface"))
			}
		case api.WatchdogRuleActionRestartContainer:
			if n := WatchdogContainer(r); n == "" {
				v.add(p("restartContainer"), "Choose the container to restart")
			} else {
				ref(v, containers, "container", n, p("restartContainer"))
			}
		case api.WatchdogRuleActionRestartModule:
			if !api.WatchdogRuleModule(WatchdogModule(r)).Valid() {
				v.add(p("restartModule"), "Choose platform, ips, antivirus, dns-filter or ai-gateway")
			}
		case api.WatchdogRuleActionRunActions:
			if len(List(r.Run)) == 0 {
				v.add(p("run"), "Choose the actions to run")
			}
		case api.WatchdogRuleActionRestartFirewall:
		default:
			v.add(p("action"), "%q is not something to do", r.Action)
		}
		refs(v, actions, "action", List(r.Run), p("run"))
		refs(v, actions, "action", List(r.Afterwards), p("afterwards"))
		if r.AtLast != nil && *r.AtLast != "" && !r.AtLast.Valid() {
			v.add(p("atLast"), "Choose nothing or restart-firewall")
		}
	}
}
