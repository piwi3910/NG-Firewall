// Package hardware watches the machine that the firewall runs on: processor,
// memory, sensors, drives and network cards. Almost everything comes from
// files of Linux, so looking costs nearly nothing.
package hardware

import (
	"context"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/nic"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ptp"
)

const (
	slow = 10 * time.Second // between two looks when nobody watches
	fast = 2 * time.Second
	// watched is how long after a question somebody still watches.
	watched = 30 * time.Second
	// Drives and modules in ports answer slowly, so they are asked less often.
	healthEvery = 30 * time.Minute
	moduleEvery = 5 * time.Minute

	healthUnit  = "kvguard-drive-health.service"
	sensorsUnit = "kvguard-sensors.service"
	// sensorsDir is where that unit writes what became of each driver.
	sensorsDir = "run/kvguard-sensors"
	// HealthDir is where that unit writes what the drives say.
	HealthDir = "/run/kvguard-drive-health"
)

// Monitor remembers the last look at the machine.
type Monitor struct {
	root     string // before all paths, for tests
	units    bool   // ask the drives, load drivers for sensors, and judge what the machine can do
	publish  func(kind, name, text string)
	module   func(port string) (*module, error)
	socket   func(port string) (socket, error)
	stamps   func(port string) (ptp.Stamps, error)
	largest  func() (map[string]int, error)
	drop     func() (map[int]bool, error)
	features func(port string) (map[string]nic.Feature, error)

	mu      sync.Mutex
	asked   time.Time
	now     api.Hardware
	last    *counters
	fixed   *fixed
	turned  map[string]bool // fans that turned
	modules map[string]*module
	looked  time.Time // at the modules
	watch   watcher
}

// fixed is what does not change while the machine runs.
type fixed struct {
	machine   api.HardwareMachine
	processor api.HardwareProcessor
	modules   []api.HardwareMemoryModule
}

// New makes a monitor. Without units it starts nothing on the system.
func New(units bool) *Monitor {
	return &Monitor{units: units, publish: events.Publish, module: readModule, socket: readSocket, stamps: ptp.Look, largest: largest, drop: droppers, features: nic.Features, turned: map[string]bool{}, modules: map[string]*module{}, watch: watcher{}}
}

// Run looks at the machine until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	if m.units {
		go m.health(ctx)
	}
	t := time.NewTicker(fast)
	defer t.Stop()
	var last time.Time
	for {
		m.mu.Lock()
		if now := time.Now(); now.Sub(last) >= slow-fast/2 || now.Sub(m.asked) < watched {
			m.look(now)
			last = now
		}
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// health loads drivers for the sensors of the mainboard, and asks the drives
// about themselves now and then. That needs rights that this service has not.
func (m *Monitor) health(ctx context.Context) {
	start := func(unit string) {
		c, stop := context.WithTimeout(ctx, 3*time.Minute)
		defer stop()
		if err := exec.CommandContext(c, "systemctl", "start", unit).Run(); err != nil && ctx.Err() == nil {
			slog.Warn("a helper for the hardware did not work", "unit", unit, "error", err)
		}
	}
	if runtime.GOARCH == "amd64" {
		start(sensorsUnit)
	}
	for {
		start(healthUnit)
		select {
		case <-ctx.Done():
			return
		case <-time.After(healthEvery):
		}
	}
}

// Status is the last look. Asking makes the monitor look more often for a while.
func (m *Monitor) Status() api.Hardware {
	m.mu.Lock()
	m.asked = time.Now()
	m.mu.Unlock()
	return m.Last()
}

// Last is the last look, for those that ask all the time.
func (m *Monitor) Last() api.Hardware {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if now.Sub(m.now.Time) > slow+fast {
		m.look(now)
	}
	return m.now
}

// look must run with the lock.
func (m *Monitor) look(now time.Time) {
	if m.fixed == nil {
		m.fixed = m.readFixed()
	}
	c := m.count(now)
	h := api.Hardware{Time: now, Machine: m.fixed.machine, Processor: m.fixed.processor}
	m.processor(&h.Processor, m.last, c)
	h.Memory = m.memory()
	h.Memory.Modules = m.fixed.modules
	if m.looked.IsZero() || now.Sub(m.looked) >= moduleEvery {
		m.readModules()
		m.looked = now
	}
	h.Ports = m.ports(m.last, c)
	h.Drives = m.drives(m.last, c)
	h.FileSystems = m.fileSystems()
	h.Processes = processes(m.last, c)
	h.Temperatures, h.Fans, h.Readings = m.sensors()
	m.moreSensors(&h, m.last, c)
	m.explain(&h)
	h.Problems = m.watch.problems(now, &h, m.publish)
	m.now, m.last = h, c
}

// Values are the measurements that graphs show over time.
func (m *Monitor) Values() map[string]float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]float64{}
	h := &m.now
	if h.Time.IsZero() {
		return out
	}
	put := func(kind api.HardwareSeriesKind, name string, v *float64) {
		if v != nil {
			out[Series(kind, name)] = *v
		}
	}
	put(api.HardwareSeriesKindProcessor, "all", h.Processor.Percent)
	put(api.HardwareSeriesKindProcessor, "network", h.Processor.Network)
	put(api.HardwareSeriesKindProcessor, "waiting", h.Processor.Waiting)
	if h.Memory.Total > 0 {
		out[Series(api.HardwareSeriesKindMemory, "used")] = 100 * float64(h.Memory.Used) / float64(h.Memory.Total)
	}
	for _, t := range h.Temperatures[:min(48, len(h.Temperatures))] {
		put(api.HardwareSeriesKindTemperature, t.Name, &t.Celsius)
	}
	for _, f := range h.Fans[:min(16, len(h.Fans))] {
		out[Series(api.HardwareSeriesKindFan, f.Name)] = float64(f.Rpm)
	}
	for _, r := range h.Readings {
		if r.Unit == api.HardwareReadingUnitWatt {
			put(api.HardwareSeriesKindPower, r.Name, &r.Value)
		}
	}
	for _, f := range h.FileSystems {
		if f.Size > 0 {
			out[Series(api.HardwareSeriesKindFileSystem, f.Path)] = 100 * float64(f.Used) / float64(f.Size)
		}
	}
	for _, d := range h.Drives[:min(12, len(h.Drives))] {
		put(api.HardwareSeriesKindRead, d.Name, d.ReadBytesPerSecond)
		put(api.HardwareSeriesKindWrite, d.Name, d.WriteBytesPerSecond)
	}
	for _, p := range h.Ports[:min(32, len(h.Ports))] {
		if p.ReceivePacketsPerSecond != nil && p.SendPacketsPerSecond != nil {
			out[Series(api.HardwareSeriesKindPackets, p.Name)] = *p.ReceivePacketsPerSecond + *p.SendPacketsPerSecond
		}
		if v, ok := m.watch.lost[p.Name]; ok {
			out[Series(api.HardwareSeriesKindLost, p.Name)] = v
		}
	}
	return out
}

const prefix = "hardware\x00"

// Series is the name of a measurement in the history.
func Series(kind api.HardwareSeriesKind, name string) string {
	return prefix + string(kind) + "\x00" + name
}

// Parse is the opposite of Series.
func Parse(s string) (kind api.HardwareSeriesKind, name string, ok bool) {
	s, ok = strings.CutPrefix(s, prefix)
	if !ok {
		return "", "", false
	}
	k, name, ok := strings.Cut(s, "\x00")
	return api.HardwareSeriesKind(k), name, ok
}

// Helpers to read files of Linux.

func (m *Monitor) path(p string) string { return filepath.Join(m.root+"/", p) }

func (m *Monitor) glob(pattern string) []string {
	l, _ := filepath.Glob(m.path(pattern))
	slices.SortFunc(l, natural)
	return l
}

func text(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.Trim(string(b), "\x00"))
}

func number(path string) (float64, bool) {
	v, err := strconv.ParseFloat(text(path), 64)
	return v, err == nil
}

func integer(path string) int64 {
	v, _ := strconv.ParseInt(text(path), 10, 64)
	return v
}

// some returns a pointer, or nil for the zero value.
func some[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}

// tidy rounds to two decimals.
func tidy(v float64) *float64 {
	v = math.Round(v*100) / 100
	return &v
}

// natural sorts eth2 before eth10.
func natural(a, b string) int {
	for a != "" && b != "" {
		if digit(a[0]) && digit(b[0]) {
			x, y := digits(a), digits(b)
			n, m := strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
			if len(n) != len(m) {
				return len(n) - len(m)
			}
			if c := strings.Compare(n, m); c != 0 {
				return c
			}
			a, b = a[len(x):], b[len(y):]
			continue
		}
		if a[0] != b[0] {
			return int(a[0]) - int(b[0])
		}
		a, b = a[1:], b[1:]
	}
	return len(a) - len(b)
}

func digit(c byte) bool { return c >= '0' && c <= '9' }

func digits(s string) string {
	i := 0
	for i < len(s) && digit(s[i]) {
		i++
	}
	return s[:i]
}
