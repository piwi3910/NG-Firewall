// Package ups watches a battery backup, tells about power cuts and shuts the
// firewall down before the battery is empty.
package ups

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// CutFile tells the last step of the shutdown to switch the UPS off.
	CutFile = "/run/kvguard/ups-cut"

	defaultPercent = 20
	defaultMinutes = 5
)

// Manager follows the UPS of the running configuration.
type Manager struct {
	publish  func(kind, name, text string)
	powerOff func(ctx context.Context, u api.Ups) error

	every time.Duration // between two looks
	lost  time.Duration // without an answer until that is news
	grace time.Duration // for messages to leave before the shutdown

	mu     sync.Mutex
	conf   *api.Ups
	cancel context.CancelFunc
	status api.UpsStatus
}

// New returns a manager that is idle until Follow gets a UPS. Without
// services it never shuts the machine down.
func New(services bool) *Manager {
	m := &Manager{publish: events.Publish, powerOff: powerOff, every: 3 * time.Second, lost: time.Minute, grace: 15 * time.Second}
	if !services {
		m.powerOff = func(context.Context, api.Ups) error { return nil }
	}
	return m
}

func powerOff(ctx context.Context, u api.Ups) error {
	if *u.Connection == api.UpsConnectionUsb && !model.Bool(u.KeepOutlets) {
		if err := store.Write(CutFile, []byte(model.UpsDriver(u)+"\n"), 0o600); err != nil {
			slog.Error("the outlets of the UPS stay on", "error", err)
		}
	}
	out, err := exec.CommandContext(ctx, "systemctl", "poweroff").CombinedOutput()
	if err != nil {
		_ = os.Remove(CutFile)
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Follow uses the UPS of c from now on.
func (m *Manager) Follow(ctx context.Context, c model.Config) {
	var next *api.Ups
	if model.HasUps(c) {
		next = c.Ups
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if reflect.DeepEqual(m.conf, next) {
		return
	}
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.conf, m.status = next, api.UpsStatus{Configured: next != nil}
	if next != nil {
		ctx, m.cancel = context.WithCancel(ctx)
		go m.watch(ctx, *next)
	}
}

// Status describes the UPS now.
func (m *Manager) Status() api.UpsStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// Power returns an error while the power is out, for monitors.
func (m *Manager) Power() error {
	if s := m.Status(); model.Bool(s.OnBattery) {
		return errors.New("the power is out")
	}
	return nil
}

// reading is what one look at the UPS found.
type reading struct {
	api.UpsStatus
	low    bool // the UPS says that the battery is nearly empty
	forced bool // the machine with the UPS shuts everything down
}

func read(v map[string]string) reading {
	number := func(k string) *float64 {
		f, err := strconv.ParseFloat(v[k], 64)
		if err != nil {
			return nil
		}
		return &f
	}
	whole := func(k string) *int {
		if f := number(k); f != nil {
			return model.Ptr(int(*f))
		}
		return nil
	}
	flags := strings.Fields(v["ups.status"])
	has := func(f string) bool { return slices.Contains(flags, f) }
	r := reading{low: has("LB"), forced: has("FSD")}
	r.UpsStatus = api.UpsStatus{
		Configured: true, Answers: true,
		OnBattery: model.Ptr(has("OB")), ReplaceBattery: model.Ptr(has("RB")),
		BatteryPercent: whole("battery.charge"), RuntimeSeconds: whole("battery.runtime"),
		LoadPercent: whole("ups.load"), InputVoltage: number("input.voltage"),
	}
	var words []string
	for _, k := range []string{"mfr", "model"} {
		w := v["device."+k]
		if w == "" {
			w = v["ups."+k]
		}
		if w = strings.TrimSpace(w); w != "" {
			words = append(words, w)
		}
	}
	if len(words) > 0 {
		r.Model = model.Ptr(strings.Join(words, " "))
	}
	return r
}

// left says how much the battery has, for messages.
func left(s api.UpsStatus) string {
	var out []string
	if s.BatteryPercent != nil {
		out = append(out, fmt.Sprintf("%d%%", *s.BatteryPercent))
	}
	if s.RuntimeSeconds != nil {
		out = append(out, fmt.Sprintf("about %d minutes", *s.RuntimeSeconds/60))
	}
	if len(out) == 0 {
		return ""
	}
	return ". The battery has " + strings.Join(out, " or ") + " left"
}

// mustEnd says why the firewall has to shut down now, or nothing.
func mustEnd(u api.Ups, r reading) string {
	limit := func(n *int, otherwise int) int {
		if n == nil {
			return otherwise
		}
		return *n
	}
	percent, minutes := limit(u.ShutdownPercent, defaultPercent), limit(u.ShutdownMinutes, defaultMinutes)
	switch {
	case r.forced:
		return "The machine with the UPS announced the end of the power"
	case !model.Bool(r.OnBattery):
		return ""
	case r.low:
		return "The battery of the UPS is nearly empty"
	case r.BatteryPercent != nil && percent > 0 && *r.BatteryPercent <= percent:
		return fmt.Sprintf("The battery of the UPS has only %d%% left", *r.BatteryPercent)
	case r.RuntimeSeconds != nil && minutes > 0 && *r.RuntimeSeconds <= 60*minutes:
		return fmt.Sprintf("The battery of the UPS lasts only %d more minutes", *r.RuntimeSeconds/60)
	}
	return ""
}

func (m *Manager) watch(ctx context.Context, u api.Ups) {
	var c *client
	defer func() {
		if c != nil {
			c.conn.Close()
		}
	}()
	look := func() (reading, error) {
		var err error
		if c == nil {
			if c, err = dial(ctx, u); err != nil {
				c = nil
				return reading{}, err
			}
		}
		v, err := c.variables()
		if err == nil && v["ups.status"] == "" {
			err = errors.New("the UPS does not say whether the power is on")
		}
		if err != nil {
			c.conn.Close()
			c = nil
			return reading{}, err
		}
		return read(v), nil
	}
	name, last := "ups", time.Now()
	var out, silent, worn bool // what was told already
	var ending time.Time       // when to shut down
	ended := false
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-time.After(m.every):
			}
		}
		r, err := look()
		if ctx.Err() != nil {
			return
		}
		why := ""
		if err != nil {
			gone := time.Since(last) >= m.lost
			m.mu.Lock()
			s := m.status
			if gone {
				// Old values would look like news. That the power was out stays.
				s = api.UpsStatus{Configured: true, OnBattery: s.OnBattery, Model: s.Model, ShuttingDown: s.ShuttingDown}
			}
			s.Answers, s.Error = false, model.Ptr(err.Error())
			m.set(ctx, s)
			m.mu.Unlock()
			if gone && !silent {
				silent = true
				m.publish("power-ups-down", name, "The UPS does not answer: "+err.Error())
			}
			if gone && out {
				// Nobody can tell any more when the battery is empty.
				why = "The power is out and the UPS does not answer"
			}
			if !ending.IsZero() {
				// Only the UPS can say that the power is back.
				why = "The UPS does not answer any more"
			}
		} else {
			last = time.Now()
			m.mu.Lock()
			if !ending.IsZero() {
				r.ShuttingDown = model.Ptr(true)
			}
			m.set(ctx, r.UpsStatus)
			m.mu.Unlock()
			if silent {
				silent = false
				m.publish("power-ups-up", name, "The UPS answers again")
			}
			if now := *r.OnBattery; now != out {
				out = now
				if out {
					m.publish("power-down", name, "The power is out"+left(r.UpsStatus))
				} else {
					m.publish("power-up", name, "The power is back")
				}
			}
			if now := *r.ReplaceBattery; now != worn {
				worn = now
				if worn {
					m.publish("power-battery-down", name, "The UPS asks for a new battery")
				} else {
					m.publish("power-battery-up", name, "The UPS is content with its battery again")
				}
			}
			why = mustEnd(u, r)
		}
		switch {
		case why == "" || model.Bool(u.OnlyWarn) || ended:
			ending = time.Time{}
		case ending.IsZero():
			ending = time.Now().Add(m.grace)
			m.publish("power-shutdown", name, why+". The firewall shuts down now")
		case time.Now().After(ending):
			ended = true
			if err := m.powerOff(ctx, u); err != nil {
				slog.Error("shutting down failed", "error", err)
				ended = false
				ending = time.Time{}
			}
		}
	}
}

// set stores s unless another UPS took over. The caller holds mu.
func (m *Manager) set(ctx context.Context, s api.UpsStatus) {
	if ctx.Err() == nil {
		m.status = s
	}
}
