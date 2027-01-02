// Package clock reads satellite receivers, pulses and hardware clocks for
// chrony, and tells how the clock of the firewall is doing.
//
// chrony stops when a device that it reads itself is missing. A USB receiver
// that is unplugged would so take the time away from the whole network. So kvguardd
// reads the devices and hands chrony the samples.
package clock

import (
	"context"
	"fmt"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ptp"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Manager reads the devices of the running configuration.
type Manager struct {
	publish func(kind, name, text string)
	ask     func(ctx context.Context, args ...string) ([][]string, error) // chrony
	module  func(ctx context.Context, name string) error                  // loads a part of the kernel
	sys     string                                                        // where the kernel describes devices
	every   time.Duration                                                 // between two looks
	lost    time.Duration                                                 // without a source until that is news

	mu      sync.Mutex
	c       model.Config
	sources map[string]*source
	stop    map[string]context.CancelFunc
	speed   map[string]int // of each port, as an index into speeds
	synced  bool
	started bool
	since   time.Time // since when there is no source
	bad     bool      // an event said so
}

// New returns a manager that is idle until Follow. Without services it does not
// load parts of the kernel.
func New(services bool) *Manager {
	m := &Manager{publish: events.Publish, ask: chronyc, sys: "/sys", every: 10 * time.Second, lost: 15 * time.Minute,
		sources: map[string]*source{}, stop: map[string]context.CancelFunc{}, speed: map[string]int{}}
	m.module = func(ctx context.Context, name string) error {
		if !services {
			return fmt.Errorf("%s is not loaded", name)
		}
		// This service has no right to do it itself.
		return exec.CommandContext(ctx, "systemctl", "start", "modprobe@"+name+".service").Run()
	}
	return m
}

// Follow uses the time sources of c from now on.
func (m *Manager) Follow(ctx context.Context, c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.c = c
	next := map[string]render.TimeClock{}
	for _, t := range render.TimeClocks(c) {
		next[t.Source.Name] = t
	}
	for name, s := range m.sources {
		if t, ok := next[name]; !ok || !reflect.DeepEqual(t, s.def) {
			m.stop[name]()
			delete(m.sources, name)
			delete(m.stop, name)
		}
	}
	for name, t := range next {
		if m.sources[name] == nil {
			s := &source{m: m, def: t, status: api.TimeReceiver{Name: name, Device: model.Str(t.Source.Device)}}
			var own context.Context
			own, m.stop[name] = context.WithCancel(ctx)
			m.sources[name] = s
			go s.run(own)
		}
	}
	if !m.started {
		m.started, m.since = true, time.Now()
		go m.watch(ctx)
	}
}

// follows tells whether the clock follows a source.
func (m *Manager) follows() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.synced
}

func (m *Manager) lastSpeed(path string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.speed[path]
}

func (m *Manager) keepSpeed(path string, n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.speed[path] = n
}

func (m *Manager) receivers() []*source {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*source
	for _, s := range m.sources {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *source) int { return strings.Compare(a.def.Source.Name, b.def.Source.Name) })
	return out
}

func (m *Manager) watch(ctx context.Context) {
	failing := map[*source]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(m.every):
		}
		m.look(ctx)
		now := time.Now()
		list := m.receivers()
		for _, s := range list {
			st := s.view()
			if st.Working {
				delete(failing, s)
				if s.bad {
					s.bad = false
					m.publish("time-receiver-up", st.Name, "The time source "+st.Name+" works again")
				}
				continue
			}
			if _, known := failing[s]; !known {
				failing[s] = now
			}
			if !s.bad && now.Sub(failing[s]) >= m.lost {
				s.bad = true
				why := model.Str(st.Error)
				if why == "" {
					why = "it says nothing"
				}
				m.publish("time-receiver-down", st.Name, "The time source "+st.Name+" does not work: "+why)
			}
		}
		for s := range failing {
			if !slices.Contains(list, s) {
				delete(failing, s)
			}
		}
	}
}

// quality tells PTP servers how right the clock is.
func quality(c model.Config, st api.TimeStatus) ptp.Clock {
	q := ptp.Clock{At: time.Now()}
	if !st.Synchronized || st.AccuracySeconds == nil {
		return q
	}
	q.Accuracy, q.Source = *st.AccuracySeconds, ptp.Other
	for _, s := range model.TimeSources(c) {
		if s.Name == model.Str(st.Source) {
			switch s.Type {
			case api.TimeSourceTypeGps, api.TimeSourceTypePulse:
				q.Source = ptp.Receiver
			case api.TimeSourceTypePtp:
				q.Source = ptp.Ptp
			}
		}
	}
	return q
}

// look finds out whether the clock follows a source. That chrony itself stopped
// is noticed elsewhere.
func (m *Manager) look(ctx context.Context) {
	st, err := m.state(ctx)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.synced = st.Synchronized
	c := m.c
	said := ""
	switch now := time.Now(); {
	case m.synced:
		if m.bad {
			said = "time-up"
		}
		m.bad, m.since = false, now
	case !m.bad && now.Sub(m.since) >= m.lost:
		m.bad, said = true, "time-down"
	}
	m.mu.Unlock()
	if len(model.PtpServers(c)) > 0 {
		ptp.Tell(quality(c, st))
	}
	switch said {
	case "time-up":
		m.publish(said, "clock", "The clock follows a time source again")
	case "time-down":
		m.publish(said, "clock", "No time source answers, so the clock slowly goes wrong. Encryption, sign-in with codes and schedules need the right time")
	}
}
