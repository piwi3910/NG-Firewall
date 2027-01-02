package server

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/history"
	"github.com/azrtydxb/Kuvryn-Guard/internal/incident"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

const (
	measureEvery = 10 * time.Second
	usageEvery   = 30 * time.Second
	saveEvery    = time.Hour
)

// Past measures the firewall all the time and remembers it for graphs.
type Past struct {
	*history.History
	allowed, blocked, alerts atomic.Int64
}

// NewPast continues the history h.
func NewPast(h *history.History) *Past { return &Past{History: h} }

// Seen counts an event of the log.
func (p *Past) Seen(e api.Event) {
	if e.Kind == api.EventKindIps || e.Kind == api.EventKindWeb || e.Kind == api.EventKindMalware {
		p.alerts.Add(1)
	}
	if e.Action == nil {
		return
	}
	switch *e.Action {
	case api.EventActionAllow:
		p.allowed.Add(1)
	case api.EventActionDeny, api.EventActionReject, api.EventActionBlock:
		p.blocked.Add(1)
	}
}

// Save keeps the history for the next start.
func (p *Past) Save() {
	if err := p.History.Save(); err != nil {
		slog.Error("the history of the graphs is not saved", "error", err)
	}
}

// gauge turns counters into speeds.
type gauge struct {
	at   time.Time
	last map[string]float64
	// servers belongs to the measurements of the load balancer.
	servers balancing
}

// speeds returns the growth per second of each counter since the last call.
func (g *gauge) speeds(now time.Time, counters map[string]float64) map[string]float64 {
	out := map[string]float64{}
	if s := now.Sub(g.at).Seconds(); s > 0 {
		for k, v := range counters {
			// A counter that went back is a new one.
			if old, ok := g.last[k]; ok && v >= old {
				out[k] = (v - old) / s
			}
		}
	}
	g.at, g.last = now, counters
	return out
}

// Measure fills the history until ctx ends.
func (s *Server) Measure(ctx context.Context) {
	go s.measureUsage(ctx)
	var g gauge
	t := time.NewTicker(measureEvery)
	defer t.Stop()
	saved := time.Now()
	for {
		now := time.Now()
		values := s.measure(now, &g)
		s.Past.Add(now, values)
		if s.Incidents != nil {
			s.Incidents.Measured(now, values)
		}
		if now.Sub(saved) > saveEvery {
			s.Past.Save()
			saved = now
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) measure(now time.Time, g *gauge) map[string]float64 {
	counters := map[string]float64{
		history.Allowed: float64(s.Past.allowed.Load()), history.Blocked: float64(s.Past.blocked.Load()), history.Alerts: float64(s.Past.alerts.Load()),
	}
	for _, i := range s.engine.View().Interfaces {
		dir := filepath.Join("/sys/class/net", i.Name, "statistics")
		if w := readWord(dir + "/rx_bytes"); w != "" {
			n, _ := strconv.ParseFloat(w, 64)
			counters[history.Receive+i.Name], counters[history.Send+i.Name] = n*8, float64(readInt(dir+"/tx_bytes"))*8
		}
	}
	own := map[string]float64{}
	s.measureServers(&g.servers, own, counters)
	busy, total := processor()
	counters["busy"], counters["total"] = busy, total
	out := g.speeds(now, counters)
	for _, k := range []string{history.Allowed, history.Blocked, history.Alerts} {
		if v, ok := out[k]; ok {
			out[k] = v * 60
		}
	}
	if out["total"] > 0 {
		out[history.Processor] = 100 * out["busy"] / out["total"]
	}
	delete(out, "busy")
	delete(out, "total")
	if all, used := memory(); all > 0 {
		out[history.Memory] = 100 * float64(used) / float64(all)
	}
	if w := readWord("/proc/sys/net/netfilter/nf_conntrack_count"); w != "" {
		out[history.Connections], _ = strconv.ParseFloat(w, 64)
	}
	if v, ok := warmth("/sys/class/hwmon"); ok {
		out[history.Temperature] = v
	}
	maps.Copy(out, own)
	maps.Copy(out, s.Hardware.Values())
	s.measureWays(out)
	return out
}

// measureWays adds the delay and loss of everything that is measured over a line.
func (s *Server) measureWays(out map[string]float64) {
	put := func(what, name string, delay, loss *float64) {
		if delay != nil {
			out[history.Delay+incident.On(what, name)] = *delay
		}
		if loss != nil {
			out[history.Loss+incident.On(what, name)] = *loss
		}
	}
	if s.Lines != nil {
		for name, l := range s.Lines.Lately() {
			put("interface", name, l.Milliseconds, &l.LossPercent)
		}
	}
	if s.Sdwan != nil {
		for _, l := range s.Sdwan.Status().Lines {
			put("sdwan-line", l.Name, l.Measure.LatencyMs, l.Measure.LossPercent)
		}
	}
	if s.Monitors != nil {
		for _, m := range s.Monitors.Status() {
			if m.Up && m.Tested {
				put("monitor", m.Name, m.Milliseconds, nil)
			}
		}
	}
}

// processor returns how long all cores together worked, and the time that passed.
func processor() (busy, total float64) {
	b, _ := os.ReadFile("/proc/stat")
	first, _, _ := strings.Cut(string(b), "\n")
	f := strings.Fields(first)
	for i := 1; i < len(f) && i <= 8; i++ { // what follows is counted already
		n, _ := strconv.ParseFloat(f[i], 64)
		total += n
		if i != 4 && i != 5 { // idle, and waiting for a disk
			busy += n
		}
	}
	return busy, total
}

// warmth returns the highest temperature of the processor. Other sensors are left
// alone, because asking a disk can wake it up.
func warmth(sys string) (highest float64, ok bool) {
	names, _ := filepath.Glob(sys + "/*/name")
	for _, n := range names {
		switch readWord(n) {
		case "coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal", "cpu-thermal", "acpitz":
		default:
			continue
		}
		files, _ := filepath.Glob(filepath.Dir(n) + "/temp*_input")
		for _, f := range files {
			if v, err := strconv.ParseFloat(readWord(f), 64); err == nil && v > 0 {
				highest, ok = max(highest, v/1000), true
			}
		}
	}
	return highest, ok
}

func (s *Server) measureUsage(ctx context.Context) {
	m := diag.NewMeter()
	failed := false
	for {
		start := time.Now()
		u, err := m.Read(ctx, inside(s.engine.Effective()), func(protocol string, source, destination netip.Addr, sourcePort, port int) string {
			_, _, _, app := s.Traffic.Owner(traffic.Conn{Protocol: protocol, Source: source.String(), Dest: destination.String(), SrcPort: sourcePort, DstPort: port})
			return app
		})
		if err == nil {
			s.Past.Use(start, u)
		} else if !failed && ctx.Err() == nil {
			slog.Warn("cannot measure who uses the line", "error", err)
		}
		failed = err != nil
		select {
		case <-ctx.Done():
			return
		// A busy firewall has a long table. Reading it must not take over.
		case <-time.After(max(usageEvery, 100*time.Since(start))):
		}
	}
}

func rangeOf(r *api.HistoryRange) history.Range {
	if r != nil {
		switch *r {
		case api.HistoryRangeDay:
			return history.Day
		case api.HistoryRangeWeek:
			return history.Week
		case api.HistoryRangeMonth:
			return history.Month
		}
	}
	return history.Hour
}

func (s *Server) GetMeasurements(_ context.Context, r api.GetMeasurementsRequestObject) (api.GetMeasurementsResponseObject, error) {
	g := s.Past.Read(rangeOf(r.Params.Range), time.Now())
	of := func(name string) api.Values {
		if v := g.Values[name]; v != nil {
			return v
		}
		return api.Values{}
	}
	out := api.GetMeasurements200JSONResponse{
		From: g.From, StepSeconds: int(g.Step.Seconds()), Interfaces: []api.InterfaceMeasurements{},
		Machine:   api.MachineMeasurements{Processor: of(history.Processor), Memory: of(history.Memory), Connections: of(history.Connections), Temperature: of(history.Temperature)},
		Published: []api.PublishedMeasurements{},
		Log:       api.LogMeasurements{Allowed: of(history.Allowed), Blocked: of(history.Blocked), Alerts: of(history.Alerts)},
	}
	for _, k := range slices.Sorted(maps.Keys(g.Values)) {
		if name, ok := strings.CutPrefix(k, history.Receive); ok {
			out.Interfaces = append(out.Interfaces, api.InterfaceMeasurements{Name: name, Receive: of(k), Send: of(history.Send + name)})
		}
		if name, ok := strings.CutPrefix(k, pastRequests); ok {
			out.Published = append(out.Published, api.PublishedMeasurements{Name: name, Requests: of(k), Errors: of(pastErrors + name), Response: of(pastResponse + name), Up: of(pastServers + name)})
		}
	}
	return out, nil
}

func (s *Server) GetUsage(ctx context.Context, r api.GetUsageRequestObject) (api.GetUsageResponseObject, error) {
	u := s.Past.Used(rangeOf(r.Params.Range), time.Now())
	name := s.deviceNames(ctx, s.engine.Effective())
	top := func(m map[string]history.Traffic, named bool) []api.UsageEntry {
		out := []api.UsageEntry{}
		for _, k := range history.Top(m, 10) {
			e := api.UsageEntry{Key: k, ReceivedBytes: m[k].Received, SentBytes: m[k].Sent}
			if named {
				if n, _ := name(k); n != "" {
					e.Name = &n
				}
			}
			out = append(out, e)
		}
		return out
	}
	return api.GetUsage200JSONResponse{Devices: top(u.Devices, true), Apps: top(u.Apps, false), Destinations: top(u.Destinations, false)}, nil
}
