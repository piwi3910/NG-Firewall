package monitor

import (
	"context"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// switching is a manager with a backup policy, which an action turns on while a monitor is down.
func switching(t *testing.T) (m *Manager, c *model.Config, comments *[]string) {
	m = New(false)
	m.File = filepath.Join(t.TempDir(), "switched.json")
	kind := api.ActionKindPolicy
	c = &model.Config{
		Policies: []api.Policy{{Name: "backup", Uuid: model.Ptr("0b5c2b2e-52a8-4c3c-9a52-5d3a3c8f7a01"), Action: api.PolicyActionAllow, Disabled: model.Ptr(true)}},
		Actions: &[]api.Action{
			{Name: "on", Type: api.ActionTypeTurnOn, Kind: &kind, Item: model.Ptr("backup")},
			{Name: "off", Type: api.ActionTypeTurnOff, Kind: &kind, Item: model.Ptr("backup")},
		},
	}
	comments = &[]string{}
	m.Change = func(_ context.Context, user, comment string, change func(*model.Config) error) error {
		if err := change(c); err != nil {
			return err
		}
		*comments = append(*comments, user+": "+comment)
		m.Entered(*c)
		return nil
	}
	m.Running(*c)
	m.Entered(*c)
	return m, c, comments
}

func TestActionTurnsOnAndOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, c, comments := switching(t)
		m.ctx = t.Context()
		m.act([]string{"on"}, "monitor-down", "isp", "")
		synctest.Wait()
		if model.Bool(c.Policies[0].Disabled) {
			t.Fatal("the policy is still off")
		}
		s := m.Switched()
		if len(s) != 1 || !s[0].On || s[0].By != "monitor isp" || len(s[0].Path) != 2 || s[0].Path[1] != "backup" {
			t.Fatalf("got %+v", s)
		}
		if !m.SwitchedBy("monitor-up", "isp") || m.SwitchedBy("monitor-up", "other") {
			t.Error("it does not know what turned it on")
		}
		// Again is no new version.
		m.act([]string{"on"}, "monitor-down", "isp", "")
		synctest.Wait()
		m.act([]string{"off"}, "monitor-up", "isp", "")
		synctest.Wait()
		if !model.Bool(c.Policies[0].Disabled) || len(m.Switched()) != 0 {
			t.Errorf("it is not back: %+v", m.Switched())
		}
		if want := []string{"monitor isp: Turned on policy backup", "monitor isp: Turned off policy backup"}; len(*comments) != 2 || (*comments)[0] != want[0] || (*comments)[1] != want[1] {
			t.Errorf("got %q", *comments)
		}
	})
}

// A commit that is not confirmed yet must not lose what an action wanted.
func TestActionWaitsForACommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, c, _ := switching(t)
		m.ctx = t.Context()
		pending, free := true, m.Change
		m.Change = func(ctx context.Context, u, s string, f func(*model.Config) error) error {
			if pending {
				return engine.ErrPending
			}
			return free(ctx, u, s, f)
		}
		m.act([]string{"on"}, "schedule", "day", "")
		m.act([]string{"off"}, "schedule", "night", "")
		time.Sleep(time.Minute)
		if !model.Bool(c.Policies[0].Disabled) {
			t.Fatal("it did not wait")
		}
		pending = false
		time.Sleep(time.Minute)
		if s := m.Switched(); !model.Bool(c.Policies[0].Disabled) || len(s) != 0 {
			t.Errorf("the order was lost: %+v", s)
		}
	})
}

// Whoever puts it back by hand takes over, also when the firewall started again meanwhile.
func TestAPersonTakesOver(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, c, _ := switching(t)
		m.ctx = t.Context()
		m.act([]string{"on"}, "monitor-down", "isp", "")
		synctest.Wait()
		next := New(false)
		next.Load(m.File)
		next.Entered(*c)
		if !next.SwitchedBy("monitor-up", "isp") {
			t.Fatal("forgotten after a restart")
		}
		c.Policies[0].Disabled = model.Ptr(true)
		next.Entered(*c)
		if next.SwitchedBy("monitor-up", "isp") {
			t.Error("it still counts as turned on by the monitor")
		}
	})
}

func TestDeviceAction(t *testing.T) {
	m := New(false)
	var got []string
	m.Device = func(by string, a api.Action) { got = append(got, by+" "+string(a.Type)) }
	a := api.Action{Name: "off", Type: api.ActionTypeDeviceInterfaceOff, Controller: model.Ptr("router"), DeviceInterface: model.Ptr("wwan")}
	if err := m.do(t.Context(), a, "fw", "watchdog-good", "line", ""); err != nil || len(got) != 1 || got[0] != "watchdog line device-interface-off" {
		t.Errorf("%v %q", err, got)
	}
}
