package hardware

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	// steady is how long something must last before it is a problem, and how
	// long it must be gone before that is over.
	steady = 30 * time.Second
	// cooler is how far below its limit something must be to count as cool.
	cooler = 5
	// memoryFull is the part of the memory in use that leaves no room, in percent.
	memoryFull, memoryFine = 95, 90
	// resting is the temperature below which a fan may stand still.
	resting = 60
	// Damaged packets count over this time.
	window = 5 * time.Minute
)

// problem is what was seen, and since when.
type problem struct {
	api.HardwareProblem
	since, gone time.Time
	told        bool
	name        string // for a sentence about its end
}

// before is what counters were at the start of a window.
type before struct {
	at                   time.Time
	packets, bad, missed float64
	badNow, missedNow    bool
	lastAt               time.Time
	lastBad, lastMissed  float64
}

// watcher finds out what needs attention, and tells when that begins and ends.
type watcher struct {
	open  map[string]*problem
	ports map[string]*before
	lost  map[string]float64 // damaged and missed packets of each port, per second
}

func (w *watcher) problems(now time.Time, h *api.Hardware, publish func(kind, name, text string)) []api.HardwareProblem {
	if w.open == nil {
		w.open, w.ports, w.lost = map[string]*problem{}, map[string]*before{}, map[string]float64{}
	}
	seen := map[string]bool{}
	see := func(part api.HardwareProblemPart, name string, severe bool, what, text string) {
		k := string(part) + " " + name + " " + what
		seen[k] = true
		p := w.open[k]
		if p == nil {
			p = &problem{since: now}
			w.open[k] = p
		}
		p.HardwareProblem, p.name, p.gone = api.HardwareProblem{Part: part, Name: name, Text: text, Severe: severe}, what, time.Time{}
	}
	was := func(part api.HardwareProblemPart, name, what string) bool {
		p := w.open[string(part)+" "+name+" "+what]
		return p != nil && p.told
	}
	for _, t := range h.Temperatures {
		if t.Limit != nil && (t.Hot || t.Celsius > *t.Limit-cooler && was(api.HardwareProblemPartTemperature, t.Name, "Heat")) {
			see(api.HardwareProblemPartTemperature, t.Name, true, "Heat", fmt.Sprintf("%s is too hot, %.0f °C. The limit is %.0f °C. Check the fans and the air around the firewall", t.Name, t.Celsius, *t.Limit))
		}
	}
	// Some fans rest on purpose while it is cool.
	warm := slices.ContainsFunc(h.Temperatures, func(t api.HardwareTemperature) bool { return t.Celsius >= resting })
	for _, f := range h.Fans {
		if f.Stopped && warm {
			see(api.HardwareProblemPartFan, f.Name, true, "Stopped", fmt.Sprintf("%s stopped although the firewall is warm. Check whether it is blocked or broken", f.Name))
		}
	}
	for _, d := range h.Drives {
		if d.Health == api.HardwareDriveHealthWarning || d.Health == api.HardwareDriveHealthFailing {
			failing := d.Health == api.HardwareDriveHealthFailing
			end := "Plan to replace it"
			if failing {
				end = "Make a copy of the configuration and replace it now"
			}
			see(api.HardwareProblemPartDrive, d.Name, failing, "Health", fmt.Sprintf("Drive %s: %s. %s", d.Name, strings.Join(d.Reasons, ". "), end))
		}
	}
	if m := h.Memory; m.Total > 0 {
		percent := 100 * float64(m.Used) / float64(m.Total)
		if percent >= memoryFull || percent >= memoryFine && was(api.HardwareProblemPartMemory, "memory", "Full") {
			see(api.HardwareProblemPartMemory, "memory", true, "Full", fmt.Sprintf("%.0f%% of the memory is in use. Switch off what you do not need, or add memory", percent))
		}
		if m.Uncorrected != nil && *m.Uncorrected > 0 {
			see(api.HardwareProblemPartMemory, "memory", true, "Errors", "The memory has errors that cannot be corrected. Replace the module")
		} else if m.Corrected != nil && *m.Corrected > 0 {
			see(api.HardwareProblemPartMemory, "memory", false, "Errors", fmt.Sprintf("The memory corrected %d errors since the start. If this number grows, a module is wearing out", *m.Corrected))
		}
	}
	w.look(now, h)
	for _, p := range h.Ports {
		b := w.ports[p.Name]
		if b.badNow {
			see(api.HardwareProblemPartPort, p.Name, false, "Damaged packets", fmt.Sprintf("%s has many damaged packets. Try another cable or module, or another port of the switch", p.Name))
		}
		if b.missedNow {
			see(api.HardwareProblemPartPort, p.Name, false, "Lost packets", fmt.Sprintf("%s loses packets because the firewall is too busy to take them", p.Name))
		}
		if p.HalfDuplex != nil && *p.HalfDuplex {
			see(api.HardwareProblemPartPort, p.Name, false, "Half duplex", fmt.Sprintf("%s cannot send and receive at the same time (half duplex). Set the other end to automatic, or try another cable", p.Name))
		}
	}
	out := []api.HardwareProblem{}
	for k, p := range w.open {
		if !seen[k] {
			if p.gone.IsZero() {
				p.gone = now
			}
			if !p.told || now.Sub(p.gone) >= steady {
				if p.told {
					publish("hardware-over", p.Name, p.name+" of "+p.Name+" is no longer a problem")
				}
				delete(w.open, k)
				continue
			}
		}
		if !p.told && now.Sub(p.since) >= steady {
			p.told = true
			publish("hardware-"+string(p.Part), p.Name, p.Text)
		}
		if p.told {
			out = append(out, p.HardwareProblem)
		}
	}
	slices.SortFunc(out, func(a, b api.HardwareProblem) int {
		if a.Severe != b.Severe {
			if a.Severe {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Text, b.Text)
	})
	return out
}

// look compares the counters of the ports with those from some minutes ago. A
// few bad packets, such as while a cable is plugged in, are normal.
func (w *watcher) look(now time.Time, h *api.Hardware) {
	keep := map[string]bool{}
	for _, p := range h.Ports {
		keep[p.Name] = true
		packets, bad, missed := float64(p.Received+p.Sent), float64(p.Damaged), float64(p.Missed)
		b := w.ports[p.Name]
		if b == nil || packets < b.packets || bad < b.lastBad || missed < b.lastMissed {
			w.ports[p.Name] = &before{at: now, packets: packets, bad: bad, missed: missed, lastAt: now, lastBad: bad, lastMissed: missed}
			delete(w.lost, p.Name)
			continue
		}
		if s := now.Sub(b.lastAt).Seconds(); s > 0 {
			w.lost[p.Name] = (bad - b.lastBad + missed - b.lastMissed) / s
		}
		b.lastAt, b.lastBad, b.lastMissed = now, bad, missed
		// One in ten thousand, and at least a hundred.
		many := func(n float64) bool { return n >= 100 && n*10_000 >= packets-b.packets }
		b.badNow, b.missedNow = b.badNow || many(bad-b.bad), b.missedNow || many(missed-b.missed)
		if now.Sub(b.at) >= window {
			b.badNow, b.missedNow = many(bad-b.bad), many(missed-b.missed)
			b.at, b.packets, b.bad, b.missed = now, packets, bad, missed
		}
	}
	for name := range w.ports {
		if !keep[name] {
			delete(w.ports, name)
			delete(w.lost, name)
		}
	}
}
