package watchdog

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// bench is a firewall on which time passes only when a test says so.
type bench struct {
	*Manager
	t     *testing.T
	clock time.Time
	up    time.Duration
	did   []string
	told  []string
	hold  string
}

func newBench(t *testing.T, w api.Watchdog) *bench {
	old := leave
	leave = 0
	t.Cleanup(func() { leave = old })
	b := &bench{t: t, clock: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC), up: time.Hour}
	b.Manager = b.fresh(t.TempDir())
	b.Running(model.Config{Watchdog: &w})
	return b
}

func (b *bench) fresh(dir string) *Manager {
	m := New(dir, dir)
	m.now, m.uptime = func() time.Time { return b.clock }, func() time.Duration { return b.up }
	m.publish = func(kind, _, _ string) { b.told = append(b.told, kind) }
	do := func(what string) func(context.Context, string) error {
		return func(_ context.Context, n string) error { b.did = append(b.did, what+" "+n); return nil }
	}
	m.do = Do{
		Interface: do("interface"), RestartPod: do("container"), RestartModule: do("module"),
		Actions:  func(n []string, _, _, _ string) { b.did = append(b.did, "actions "+strings.Join(n, " ")) },
		Firewall: func() error { b.did = append(b.did, "firewall"); return nil },
		Hold:     func() string { return b.hold },
		Switched: func(string) bool { return false },
		Active:   func(string) bool { return true }, Here: func(string) bool { return true },
	}
	return m
}

var errDown = errors.New("no answer")

// pass lets the rule look every 10 seconds for a while, with the same result.
func (b *bench) pass(d time.Duration, err error) {
	b.t.Helper()
	for end := b.clock.Add(d); b.clock.Before(end); b.clock = b.clock.Add(10 * time.Second) {
		for _, r := range b.rules {
			if b.result(r, err) {
				b.repair(b.t.Context(), r)
			}
		}
	}
}

func (b *bench) want(did ...string) {
	b.t.Helper()
	if !slices.Equal(b.did, did) {
		b.t.Errorf("it did %q instead of %q", b.did, did)
	}
}

func (b *bench) state(want api.WatchdogRuleStatusState) {
	b.t.Helper()
	if s := b.Status().Rules[0]; s.State != want {
		b.t.Errorf("the state is %s instead of %s", s.State, want)
	}
}

func bounce(change func(*api.WatchdogRule)) api.Watchdog {
	r := api.WatchdogRule{Name: "line", Check: api.WatchdogRuleCheckPing, Target: model.Ptr("192.0.2.1"), Action: api.WatchdogRuleActionRestartInterface, RestartInterface: model.Ptr("eth1")}
	if change != nil {
		change(&r)
	}
	return api.Watchdog{Rules: &[]api.WatchdogRule{r}}
}

func TestInterfaceThatStaysDown(t *testing.T) {
	b := newBench(t, bounce(nil))
	b.state(api.WatchdogRuleStatusStateWaiting)
	b.pass(20*time.Second, errDown)
	b.want() // two failures are not enough
	b.state(api.WatchdogRuleStatusStateFailing)
	b.pass(10*time.Second, errDown)
	b.want("interface eth1")
	b.pass(50*time.Second, errDown) // the repair gets a minute
	b.want("interface eth1")
	b.state(api.WatchdogRuleStatusStateRepairing)
	b.pass(24*time.Hour, errDown)
	b.want("interface eth1", "interface eth1", "interface eth1")
	b.state(api.WatchdogRuleStatusStateGaveUp)
	if n := len(b.told); n != 4 || b.told[3] != "watchdog-gave-up" {
		t.Errorf("it told %q", b.told)
	}
	b.pass(time.Minute, nil)
	b.state(api.WatchdogRuleStatusStateGood)
	if b.told[len(b.told)-1] != "watchdog-good" {
		t.Errorf("it told %q", b.told)
	}
	// It worked only for a minute, so this is still the same trouble.
	b.pass(time.Hour, errDown)
	b.want("interface eth1", "interface eth1", "interface eth1")
	b.pass(11*time.Minute, nil)
	b.pass(time.Minute, errDown)
	b.want("interface eth1", "interface eth1", "interface eth1", "interface eth1")
}

func TestWaitsDouble(t *testing.T) {
	b := newBench(t, bounce(func(r *api.WatchdogRule) { r.Attempts = model.Ptr(20) }))
	// After 1, 2, 4, 8, 16 and 32 minutes, and then every hour.
	b.pass(5*time.Hour, errDown)
	if n := len(b.did); n < 9 || n > 11 {
		t.Errorf("%d attempts in 5 hours", n)
	}
	b.pass(24*time.Hour, errDown)
	if r := b.rules["line"]; r.attempts != 20 {
		t.Errorf("%d attempts", r.attempts)
	}
}

func TestStartingIsNoFailure(t *testing.T) {
	b := newBench(t, bounce(func(r *api.WatchdogRule) {
		r.Check, r.Container, r.Action = api.WatchdogRuleCheckContainer, model.Ptr("web"), api.WatchdogRuleActionRestartContainer
	}))
	b.pass(20*time.Second, errDown)
	b.pass(10*time.Second, errUnknown)
	b.pass(20*time.Second, errDown)
	b.want()
	b.pass(10*time.Second, errDown)
	b.want("container web")
}

func TestRestartOfFirewall(t *testing.T) {
	last := api.WatchdogRuleAtLastRestartFirewall
	w := bounce(func(r *api.WatchdogRule) { r.Attempts, r.AtLast = model.Ptr(1), &last })
	b := newBench(t, w)
	b.up = time.Minute
	b.pass(5*time.Minute, errDown)
	b.want("interface eth1") // it runs too short
	if s := b.Status().Rules[0]; s.LastActionError == nil || !strings.Contains(*s.LastActionError, "10 minutes") {
		t.Error("nobody knows why it waits")
	}
	b.up, b.hold = time.Hour, "an update is being installed"
	b.pass(5*time.Minute, errDown)
	b.want("interface eth1")
	b.hold = ""
	b.pass(5*time.Minute, errDown)
	b.want("interface eth1", "firewall")

	// The note outlives the machine, so this ends after two.
	for range 3 {
		b.Manager = b.fresh(strings.TrimSuffix(b.file, "/watchdog-restarts.json"))
		b.Running(model.Config{Watchdog: &w})
		b.pass(30*time.Minute, errDown)
	}
	b.want("interface eth1", "firewall", "interface eth1", "firewall", "interface eth1", "interface eth1")
	b.state(api.WatchdogRuleStatusStateGaveUp)
	if n := b.Status().Restarts; n != 2 {
		t.Errorf("%d restarts", n)
	}
}

func TestRepairWaitsForItsTime(t *testing.T) {
	w := bounce(func(r *api.WatchdogRule) { r.During = &[]string{"maintenance"} })
	b := newBench(t, w)
	b.Running(model.Config{Watchdog: &w, System: api.System{Timezone: model.Ptr("UTC")}, TimeRanges: &[]api.TimeRange{{Name: "maintenance", Periods: []api.TimePeriod{{Name: "night", Start: model.Ptr("13:00"), End: model.Ptr("13:02")}}}}})
	b.pass(time.Hour, errDown) // from 12:00
	b.want()
	b.state(api.WatchdogRuleStatusStateFailing)
	b.clock = b.clock.Add(-time.Minute)
	if n := b.Status().Rules[0].Next; n == nil || n.Format("15:04") != "13:00" {
		t.Errorf("the next repair is at %v", n)
	}
	b.clock = b.clock.Add(time.Minute)
	b.pass(20*time.Minute, errDown) // the third attempt would come after the end
	b.want("interface eth1", "interface eth1")
	if n := b.Status().Rules[0].Next; n == nil || n.Format("02 15:04") != "02 13:00" {
		t.Errorf("the next repair is at %v", n)
	}
	b.pass(time.Minute, nil)
	if b.told[len(b.told)-1] != "watchdog-good" {
		t.Errorf("it told %q", b.told)
	}
}

func TestChangedRuleStartsAfresh(t *testing.T) {
	w := bounce(nil)
	b := newBench(t, w)
	b.pass(time.Hour, errDown)
	b.state(api.WatchdogRuleStatusStateGaveUp)
	b.Running(model.Config{Watchdog: &w})
	b.state(api.WatchdogRuleStatusStateGaveUp)
	n := bounce(func(r *api.WatchdogRule) { r.Target = model.Ptr("192.0.2.2") })
	b.Running(model.Config{Watchdog: &n})
	b.state(api.WatchdogRuleStatusStateWaiting)
}

func TestAnswers(t *testing.T) {
	status := http.StatusUnauthorized
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
	plain, secure := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer plain.Close()
	defer secure.Close()
	// Linux accepts connections for a program that hangs.
	hangs, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hangs.Close()
	try := func(addr, path string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		a := netip.MustParseAddrPort(addr)
		return answers(ctx, a.Addr().String(), int(a.Port()), path)
	}
	for _, s := range []*httptest.Server{plain, secure} {
		if err := errors.Join(try(s.Listener.Addr().String(), "/"), try(s.Listener.Addr().String(), "")); err != nil {
			t.Error(err)
		}
	}
	status = http.StatusBadGateway
	for _, s := range []*httptest.Server{plain} {
		if err := try(s.Listener.Addr().String(), "/"); err == nil || !strings.Contains(err.Error(), "502") {
			t.Errorf("an error page gave %v", err)
		}
	}
	if err := try(hangs.Addr().String(), ""); err != nil {
		t.Error(err)
	}
	if err := try(hangs.Addr().String(), "/"); err == nil {
		t.Error("a program that hangs answers")
	}
}

// What a repair turned on goes off again once the rule is good, and only then.
func TestActionsAfterwards(t *testing.T) {
	b := newBench(t, bounce(func(r *api.WatchdogRule) {
		r.Action, r.RestartInterface = api.WatchdogRuleActionRunActions, nil
		r.Run, r.Afterwards = &[]string{"backup-on"}, &[]string{"backup-off"}
	}))
	b.pass(time.Minute, nil)
	b.pass(20*time.Second, errDown)
	b.pass(time.Minute, nil)
	b.want() // it never repaired anything
	b.pass(30*time.Second, errDown)
	b.want("actions backup-on")
	b.pass(time.Minute, nil)
	b.want("actions backup-on", "actions backup-off")
	b.pass(time.Hour, nil)
	b.want("actions backup-on", "actions backup-off")
}
