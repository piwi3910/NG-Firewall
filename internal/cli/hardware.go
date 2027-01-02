package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// maybe writes a value with its unit, or a dash for one that is not known.
func maybe[T any](v *T, format string) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf(format, *v)
}

func perSecond(v *float64) string {
	if v == nil {
		return "-"
	}
	return size(int64(*v)) + "/s"
}

func (c *CLI) showHardware(ctx context.Context, part string) error {
	if part == "acceleration" {
		return c.showHardwareAcceleration(ctx)
	}
	var h api.Hardware
	r, err := c.Client.GetHardware(ctx)
	if err := read(r, err, &h); err != nil {
		return err
	}
	switch part {
	case "":
		c.hardwareSummary(h)
	case "processor":
		c.hardwareProcessor(h)
	case "memory":
		c.hardwareMemory(h)
	case "sensors":
		c.hardwareSensors(h)
	case "drives":
		c.hardwareDrives(h)
	case "ports":
		c.hardwarePorts(h)
	default:
		return errors.New("use: show hardware [processor|memory|sensors|drives|ports|acceleration]")
	}
	return nil
}

func (c *CLI) showHardwareAcceleration(ctx context.Context) error {
	var l []api.HardwareAcceleration
	r, err := c.Client.GetHardwareAcceleration(ctx)
	if err := read(r, err, &l); err != nil {
		return err
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "ACCELERATION\tSTATE\tFOUND\tABOUT")
		for _, x := range l {
			found := strings.Join(x.Found, ", ")
			if found == "" {
				found = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", x.Title, x.State, found, x.Text)
		}
	})
	return nil
}

func (c *CLI) hardwareSummary(h api.Hardware) {
	for _, p := range h.Problems {
		fmt.Fprintln(c.Out, p.Text)
	}
	if len(h.Problems) == 0 {
		fmt.Fprintln(c.Out, "Nothing needs attention")
	}
	fmt.Fprintln(c.Out)
	x, p := h.Machine, h.Processor
	c.table(func(w io.Writer) {
		if s := strings.TrimSpace(or(x.Vendor, "") + " " + or(x.Product, "")); s != "" {
			fmt.Fprintf(w, "Machine\t%s\n", s)
		}
		if x.Serial != nil {
			fmt.Fprintf(w, "Serial number\t%s\n", *x.Serial)
		}
		if x.Firmware != nil {
			fmt.Fprintf(w, "BIOS\t%s %s\n", *x.Firmware, or(x.FirmwareDate, ""))
		}
		if x.SecureBoot != nil {
			fmt.Fprintf(w, "Secure Boot\t%s\n", map[bool]string{true: "on", false: "off"}[*x.SecureBoot])
		}
		fmt.Fprintf(w, "Linux\t%s\n", x.Kernel)
		fmt.Fprintf(w, "Processor\t%s, %s busy\n", or(p.Model, fmt.Sprintf("%d threads", len(p.Threads))), maybe(p.Percent, "%.0f%%"))
		fmt.Fprintf(w, "Memory\t%s of %s\n", size(h.Memory.Used), size(h.Memory.Total))
		if i := slices.IndexFunc(h.Temperatures, func(t api.HardwareTemperature) bool { return t.Of == api.HardwareTemperatureOfProcessor }); i >= 0 {
			fmt.Fprintf(w, "Temperature\t%.0f °C\n", h.Temperatures[i].Celsius)
		}
		for _, d := range h.Drives {
			fmt.Fprintf(w, "Drive %s\t%s, health %s\n", d.Name, size(d.Size), d.Health)
		}
		for _, p := range h.Ports {
			fmt.Fprintf(w, "Port %s\t%s\n", p.Name, link(p))
		}
	})
}

func portKind(k *api.PortKind) string {
	if k == nil {
		return "-"
	}
	return map[api.PortKind]string{api.PortKindCopper: "copper", api.PortKindSfp: "SFP", api.PortKindWifi: "Wi-Fi", api.PortKindMobile: "mobile"}[*k]
}

func mtuOf(p api.HardwarePort) string {
	if p.MtuMax == nil {
		return maybe(p.Mtu, "%d")
	}
	return fmt.Sprintf("%s (max %d)", maybe(p.Mtu, "%d"), *p.MtuMax)
}

func link(p api.HardwarePort) string {
	switch {
	case !p.Up:
		return "no link"
	case p.Megabits == nil:
		return "up"
	case p.HalfDuplex != nil && *p.HalfDuplex:
		return fmt.Sprintf("%d Mbit/s, half duplex", *p.Megabits)
	}
	return fmt.Sprintf("%d Mbit/s", *p.Megabits)
}

func (c *CLI) hardwareProcessor(h api.Hardware) {
	p := h.Processor
	c.table(func(w io.Writer) {
		fmt.Fprintf(w, "Model\t%s\n", or(p.Model, "-"))
		fmt.Fprintf(w, "Cores\t%s, %d threads\n", maybe(p.Cores, "%d"), len(p.Threads))
		fmt.Fprintf(w, "Busy\t%s: programs %s, Linux %s, packets %s\n", maybe(p.Percent, "%.1f%%"), maybe(p.Programs, "%.1f%%"), maybe(p.System, "%.1f%%"), maybe(p.Network, "%.1f%%"))
		fmt.Fprintf(w, "Waiting for drives\t%s\n", maybe(p.Waiting, "%.1f%%"))
		fmt.Fprintf(w, "Load\t%s\n", strings.Trim(fmt.Sprint(p.Load), "[]"))
		fmt.Fprintf(w, "Clock\t%s of at most %s\n", maybe(p.Megahertz, "%d MHz"), maybe(p.MaxMegahertz, "%d MHz"))
		if p.Throttled != nil {
			fmt.Fprintf(w, "Slowed down by heat\t%d times\n", *p.Throttled)
		}
		fmt.Fprintf(w, "Lost packets\t%d\n", p.Dropped)
	})
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "THREAD\tBUSY\tPACKETS\tCLOCK")
		for _, t := range p.Threads {
			fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", t.Number, maybe(t.Percent, "%.0f%%"), maybe(t.Network, "%.0f%%"), maybe(t.Megahertz, "%d MHz"))
		}
	})
	if len(h.Processes) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "PROGRAM\tNUMBER\tBUSY\tMEMORY")
			for _, x := range h.Processes {
				fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", x.Name, x.Count, maybe(x.Percent, "%.1f%%"), size(x.Memory))
			}
		})
	}
}

func (c *CLI) hardwareMemory(h api.Hardware) {
	m := h.Memory
	c.table(func(w io.Writer) {
		fmt.Fprintf(w, "Memory\t%s\n", size(m.Total))
		fmt.Fprintf(w, "In use\t%s\n", size(m.Used))
		fmt.Fprintf(w, "Copies of files\t%s\n", size(m.Cache))
		fmt.Fprintf(w, "Free\t%s\n", size(m.Free))
		if m.SwapTotal > 0 {
			fmt.Fprintf(w, "Swap\t%s of %s\n", size(m.SwapUsed), size(m.SwapTotal))
		}
		if m.Corrected != nil {
			fmt.Fprintf(w, "Errors\t%d corrected, %d not corrected\n", *m.Corrected, *m.Uncorrected)
		}
	})
	if len(m.Modules) > 0 {
		fmt.Fprintln(c.Out)
		c.table(func(w io.Writer) {
			fmt.Fprintln(w, "SLOT\tSIZE\tTYPE\tSPEED\tVENDOR\tPART")
			for _, x := range m.Modules {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", x.Slot, size(x.Size), or(x.Type, "-"), maybe(x.Megatransfers, "%d MT/s"), or(x.Vendor, "-"), or(x.Part, "-"))
			}
		})
	}
}

func (c *CLI) hardwareSensors(h api.Hardware) {
	if len(h.Temperatures)+len(h.Fans)+len(h.Readings) == 0 {
		fmt.Fprintln(c.Out, "This machine has no sensors that Linux can read")
		return
	}
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "SENSOR\tVALUE\tLIMIT")
		for _, t := range h.Temperatures {
			mark := ""
			if t.Hot {
				mark = " (too hot)"
			}
			fmt.Fprintf(w, "%s\t%.0f °C%s\t%s\n", t.Name, t.Celsius, mark, maybe(t.Limit, "%.0f °C"))
		}
		for _, f := range h.Fans {
			fmt.Fprintf(w, "%s\t%d rpm\t-\n", f.Name, f.Rpm)
		}
		for _, r := range h.Readings {
			fmt.Fprintf(w, "%s\t%.2f %s\t-\n", r.Name, r.Value, map[api.HardwareReadingUnit]string{api.HardwareReadingUnitVolt: "V", api.HardwareReadingUnitWatt: "W"}[r.Unit])
		}
	})
	if h.NoFans != nil {
		fmt.Fprintln(c.Out, "\nNo fans: "+*h.NoFans)
	}
	if len(h.SensorChips) > 0 {
		fmt.Fprintln(c.Out, "\nChips with sensors: "+strings.Join(h.SensorChips, ", "))
	}
	for _, d := range h.SensorDrivers {
		fmt.Fprintf(c.Out, "Driver %s: %s\n", d.Name, or(d.Error, "loaded"))
	}
}

func (c *CLI) hardwareDrives(h api.Hardware) {
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "DRIVE\tMODEL\tSIZE\tHEALTH\tUSED LIFE\tHOURS\tTEMPERATURE\tREADING\tWRITING")
		for _, d := range h.Drives {
			health := string(d.Health)
			if len(d.Reasons) > 0 {
				health += ": " + strings.Join(d.Reasons, ", ")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", d.Name, or(d.Model, "-"), size(d.Size), health, maybe(d.WearPercent, "%d%%"), maybe(d.Hours, "%d"), maybe(d.Celsius, "%.0f °C"),
				perSecond(d.ReadBytesPerSecond), perSecond(d.WriteBytesPerSecond))
		}
	})
	fmt.Fprintln(c.Out)
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "FILE SYSTEM\tON\tTYPE\tSIZE\tUSED")
		for _, f := range h.FileSystems {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%.0f%%\n", f.Path, f.Device, f.Type, size(f.Size), 100*float64(f.Used)/float64(max(1, f.Size)))
		}
	})
}

// offloadsOf names what the card does now.
func offloadsOf(p api.HardwarePort) string {
	var on []string
	for _, o := range model.List(p.Offloads) {
		if o.State == api.HardwareOffloadStateActive {
			on = append(on, string(o.Name))
		}
	}
	if on == nil {
		return "-"
	}
	return strings.Join(on, ",")
}

func (c *CLI) hardwarePorts(h api.Hardware) {
	c.table(func(w io.Writer) {
		fmt.Fprintln(w, "PORT\tKIND\tLINK\tMTU\tFLOW CONTROL\tOFFLOADS\tCARD\tDRIVER\tRECEIVED\tSENT\tDAMAGED\tMISSED\tDROPPED\tLINK LOST")
		for _, p := range h.Ports {
			card := strings.TrimSpace(or(p.Vendor, "") + " " + or(p.Model, ""))
			if card == "" {
				card = "-"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\n", p.Name, portKind(p.Kind), link(p), mtuOf(p), maybe(p.FlowControl, "%s"), offloadsOf(p), card, or(p.Driver, "-"), p.Received, p.Sent, p.Damaged, p.Missed, p.Dropped, p.LinkLosses)
		}
	})
	first := true
	for _, p := range h.Ports {
		x := p.Module
		if x == nil {
			continue
		}
		if first {
			fmt.Fprintln(c.Out)
			first = false
		}
		fmt.Fprintf(c.Out, "Module in %s: %s %s, %s, light received %s, sent %s\n", p.Name, or(x.Vendor, "unknown"), or(x.Part, ""), maybe(x.Celsius, "%.0f °C"), maybe(x.ReceiveDbm, "%.1f dBm"), maybe(x.SendDbm, "%.1f dBm"))
	}
}
