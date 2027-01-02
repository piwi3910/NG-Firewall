package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestWatchdog(t *testing.T) {
	good := api.WatchdogRule{Name: "line", Check: api.WatchdogRuleCheckPing, Target: Ptr("192.0.2.1"), Action: api.WatchdogRuleActionRestartInterface, RestartInterface: Ptr("eth0")}
	for field, change := range map[string]func(*api.WatchdogRule){
		"":                 func(*api.WatchdogRule) {},
		"target":           func(r *api.WatchdogRule) { r.Target = Ptr("-f") },
		"port":             func(r *api.WatchdogRule) { r.Check = api.WatchdogRuleCheckTcp },
		"monitor":          func(r *api.WatchdogRule) { r.Check = api.WatchdogRuleCheckMonitor },
		"container":        func(r *api.WatchdogRule) { r.Check, r.Container = api.WatchdogRuleCheckContainer, Ptr("web") },
		"module":           func(r *api.WatchdogRule) { r.Check = api.WatchdogRuleCheckModule },
		"path":             func(r *api.WatchdogRule) { r.Path = Ptr("/") },
		"restartInterface": func(r *api.WatchdogRule) { r.RestartInterface = Ptr("eth9") },
		"restartContainer": func(r *api.WatchdogRule) { r.Action = api.WatchdogRuleActionRestartContainer },
		"restartModule":    func(r *api.WatchdogRule) { r.Action = api.WatchdogRuleActionRestartModule },
		"run":              func(r *api.WatchdogRule) { r.Action = api.WatchdogRuleActionRunActions },
		"waitSeconds":      func(r *api.WatchdogRule) { r.WaitSeconds = Ptr(1) },
		"name":             func(r *api.WatchdogRule) { r.Name = "a b;c" },
	} {
		r := good
		change(&r)
		v := &checker{c: Config{Interfaces: []api.Interface{{Name: "eth0"}}, Watchdog: &api.Watchdog{Rules: &[]api.WatchdogRule{r}}}}
		v.watchdog()
		var got []string
		for _, p := range v.problems {
			got = append(got, p.Path[len(p.Path)-1])
		}
		if s := strings.Join(got, " "); s != field {
			t.Errorf("%q: problems with %q", field, s)
		}
	}
}
