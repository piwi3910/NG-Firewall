package server

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	hw "github.com/azrtydxb/Kuvryn-Guard/internal/hardware"
)

func (s *Server) GetHardware(context.Context, api.GetHardwareRequestObject) (api.GetHardwareResponseObject, error) {
	h := s.Hardware.Status()
	if s.Threats != nil {
		h.Ports = withXDP(h.Ports, s.Threats.Status(s.engine.Here()).Ports)
	}
	return api.GetHardware200JSONResponse(h), nil
}

// withXDP adds to the ports whether threat blocking uses XDP there, or why not.
func withXDP(ports []api.HardwarePort, early []api.ThreatPort) []api.HardwarePort {
	ports = slices.Clone(ports) // the monitor keeps the others
	for n, p := range ports {
		at := slices.IndexFunc(early, func(x api.ThreatPort) bool { return x.Name == p.Name })
		if at < 0 || p.Offloads == nil {
			continue
		}
		list := slices.Clone(*p.Offloads)
		for i := range list {
			if list[i].Name != api.HardwareOffloadNameXdp {
				continue
			}
			list[i].Text = early[at].Reason
			if early[at].Early {
				list[i].State = api.HardwareOffloadStateActive
			}
		}
		ports[n].Offloads = &list
	}
	return ports
}

// GetHardwareAcceleration tells what makes the firewall faster here.
func (s *Server) GetHardwareAcceleration(context.Context, api.GetHardwareAccelerationRequestObject) (api.GetHardwareAccelerationResponseObject, error) {
	var early []string
	c := s.engine.Here()
	if s.Threats != nil {
		for _, p := range s.Threats.Status(c).Ports {
			if p.Early {
				early = append(early, p.Name)
			}
		}
	}
	return api.GetHardwareAcceleration200JSONResponse(s.Hardware.Acceleration(c, early)), nil
}

// GetCapabilities tells what the hardware can do, and which settings lack it.
func (s *Server) GetCapabilities(context.Context, api.GetCapabilitiesRequestObject) (api.GetCapabilitiesResponseObject, error) {
	out := api.GetCapabilities200JSONResponse{Capabilities: s.Hardware.Capabilities(), Missing: s.engine.Missing()}
	if out.Missing == nil {
		out.Missing = []api.Problem{}
	}
	return out, nil
}

func (s *Server) GetHardwareHistory(_ context.Context, r api.GetHardwareHistoryRequestObject) (api.GetHardwareHistoryResponseObject, error) {
	g := s.Past.Read(rangeOf(r.Params.Range), time.Now())
	out := api.GetHardwareHistory200JSONResponse{From: g.From, StepSeconds: int(g.Step.Seconds()), Series: []api.HardwareSeries{}}
	for _, k := range slices.Sorted(maps.Keys(g.Values)) {
		if kind, name, ok := hw.Parse(k); ok {
			out.Series = append(out.Series, api.HardwareSeries{Kind: kind, Name: name, Values: g.Values[k]})
		}
	}
	return out, nil
}

// hardwareMetrics adds what the machine reports beside load, memory and
// temperatures.
func hardwareMetrics(m *measures, h api.Hardware) {
	for _, f := range h.Fans {
		m.gauge("ngfw_fan_rpm", "Speed of a fan in turns per minute", float64(f.Rpm), "fan", f.Name)
	}
	for _, r := range h.Readings {
		if r.Unit == api.HardwareReadingUnitWatt {
			m.gauge("ngfw_power_watts", "Power that a sensor reports", r.Value, "sensor", r.Name)
		}
	}
	m.gauge("ngfw_hardware_problems", "Parts of the machine that need attention", float64(len(h.Problems)))
	m.counter("ngfw_processor_dropped_packets_total", "Packets lost because the processor was too busy", float64(h.Processor.Dropped))
	if h.Memory.Corrected != nil {
		m.counter("ngfw_memory_corrected_errors_total", "Errors that ECC memory corrected", float64(*h.Memory.Corrected))
		m.counter("ngfw_memory_uncorrected_errors_total", "Errors that ECC memory could not correct", float64(*h.Memory.Uncorrected))
	}
	for _, d := range h.Drives {
		l := []string{"drive", d.Name}
		if d.Health != api.HardwareDriveHealthUnknown {
			m.gauge("ngfw_drive_healthy", "1 when a drive reports nothing wrong", truth(d.Health == api.HardwareDriveHealthGood), l...)
		}
		if d.WearPercent != nil {
			m.gauge("ngfw_drive_wear_ratio", "Used part of the planned life of a drive, from 0", float64(*d.WearPercent)/100, l...)
		}
		if d.Celsius != nil {
			m.gauge("ngfw_drive_temperature_celsius", "Temperature of a drive", *d.Celsius, l...)
		}
		if d.WrittenBytes != nil {
			m.counter("ngfw_drive_written_bytes_total", "Written to a drive in its whole life", float64(*d.WrittenBytes), l...)
		}
	}
	for _, p := range h.Ports {
		l := []string{"port", p.Name}
		m.counter("ngfw_port_missed_packets_total", "Packets that a network card lost because the firewall was too busy", float64(p.Missed), l...)
		m.counter("ngfw_port_link_losses_total", "How often the link of a port went down", float64(p.LinkLosses), l...)
		if x := p.Module; x != nil && x.ReceiveDbm != nil {
			m.gauge("ngfw_port_receive_dbm", "Light that arrives at the module of a port", *x.ReceiveDbm, l...)
		}
	}
}
