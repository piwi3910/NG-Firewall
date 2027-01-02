package hardware

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// hotProcessor is the limit of a processor that does not tell its own.
const hotProcessor = 95

// owner finds out what a chip with sensors belongs to.
func owner(dir, chip string) (of api.HardwareTemperatureOf, name string) {
	device, err := filepath.EvalSymlinks(dir + "/device")
	if strings.HasPrefix(chip, "iwlwifi") || err == nil && (strings.Contains(device, "/ieee80211/") || exists(device+"/ieee80211")) {
		return api.HardwareTemperatureOfPort, "Wi-Fi card"
	}
	if err == nil {
		if l, _ := filepath.Glob(device + "/net/*"); len(l) > 0 {
			return api.HardwareTemperatureOfPort, "Network card " + filepath.Base(l[0])
		}
		// The sensor of an NVMe drive belongs to its controller.
		if l, _ := filepath.Glob(device + "/nvme*n*"); len(l) > 0 {
			return api.HardwareTemperatureOfDrive, "Drive " + filepath.Base(l[0])
		}
		if l, _ := filepath.Glob(device + "/block/*"); len(l) > 0 {
			return api.HardwareTemperatureOfDrive, "Drive " + filepath.Base(l[0])
		}
	}
	switch chip {
	case "coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "soc_thermal":
		return api.HardwareTemperatureOfProcessor, "Processor"
	case "jc42", "spd5118":
		return api.HardwareTemperatureOfMemory, "Memory module"
	case "nvme", "drivetemp":
		return api.HardwareTemperatureOfDrive, "Drive"
	}
	if strings.HasPrefix(chip, "r8169") {
		return api.HardwareTemperatureOfPort, "Network card"
	}
	return api.HardwareTemperatureOfBoard, "Mainboard"
}

// limit is from where on something is too hot. Many mainboards have nonsense
// there, so only chips that are known to be right count.
func limit(dir, sensor, chip string, of api.HardwareTemperatureOf) float64 {
	read := func(kind string) float64 {
		if v, ok := number(dir + "/" + sensor + "_" + kind); ok && v >= 40_000 && v <= 150_000 {
			return v / 1000
		}
		return 0
	}
	most, critical := read("max"), read("crit")
	switch of {
	case api.HardwareTemperatureOfProcessor:
		// Processors may work near their limit, and slow down by themselves there.
		if critical > 0 {
			return critical - 3
		}
		return hotProcessor
	case api.HardwareTemperatureOfBoard:
		return 0
	case api.HardwareTemperatureOfDrive, api.HardwareTemperatureOfPort, api.HardwareTemperatureOfMemory:
	}
	if most > 0 {
		return most
	}
	return critical
}

func (m *Monitor) sensors() (temperatures []api.HardwareTemperature, fans []api.HardwareFan, readings []api.HardwareReading) {
	temperatures, fans, readings = []api.HardwareTemperature{}, []api.HardwareFan{}, []api.HardwareReading{}
	used := map[string]int{}
	unique := func(name string) string {
		if used[name]++; used[name] > 1 {
			return name + " (" + strconv.Itoa(used[name]) + ")"
		}
		return name
	}
	for _, dir := range m.glob("sys/class/hwmon/hwmon[0-9]*") {
		chip := text(dir + "/name")
		if chip == "drivetemp" {
			continue // asking can keep a disk awake, and its health tells it too
		}
		of, name := owner(dir, chip)
		files, _ := filepath.Glob(dir + "/*_input")
		slices.SortFunc(files, natural)
		// A power can be an average only.
		averages, _ := filepath.Glob(dir + "/power*_average")
		for _, f := range append(files, averages...) {
			v, ok := number(f)
			if !ok {
				continue // some answer only while the part is in use
			}
			sensor, _, _ := strings.Cut(filepath.Base(f), "_")
			label := text(dir + "/" + sensor + "_label")
			switch strings.TrimRight(sensor, "0123456789") {
			case "temp":
				// Inputs without a sensor tell the ends of the scale.
				if v <= -40_000 || v == 0 || v >= 125_000 {
					continue
				}
				full := name
				if label == "" && of == api.HardwareTemperatureOfBoard {
					label = strings.TrimPrefix(sensor, "temp")
				}
				if label != "" && label != "Composite" {
					full += ", " + label
				}
				t := api.HardwareTemperature{Name: unique(full), Of: of, Celsius: *tidy(v / 1000)}
				if l := limit(dir, sensor, chip, of); l > 0 {
					t.Limit, t.Hot = &l, t.Celsius >= l
				}
				temperatures = append(temperatures, t)
			case "fan":
				if label == "" {
					label = "Fan " + strings.TrimPrefix(sensor, "fan")
				}
				label = unique(label)
				// A connector without a fan says 0.
				if v > 0 {
					m.turned[label] = true
				}
				if m.turned[label] {
					fans = append(fans, api.HardwareFan{Name: label, Rpm: int(v), Stopped: v == 0})
				}
			case "in":
				// Without a label nobody knows what it is, or how the board divides it.
				if label != "" {
					readings = append(readings, api.HardwareReading{Name: unique(label), Unit: api.HardwareReadingUnitVolt, Value: *tidy(v / 1000)})
				}
			case "power":
				if label == "" {
					label = name
				}
				readings = append(readings, api.HardwareReading{Name: unique(label), Unit: api.HardwareReadingUnitWatt, Value: *tidy(v / 1e6)})
			}
		}
	}
	return temperatures, fans, readings
}

// moreSensors adds what does not come from chips of the mainboard.
func (m *Monitor) moreSensors(h *api.Hardware, last, now *counters) {
	for _, p := range h.Ports {
		if x := m.modules[p.Name]; x != nil && x.Celsius != nil {
			t := api.HardwareTemperature{Name: "Module in " + p.Name, Of: api.HardwareTemperatureOfPort, Celsius: *x.Celsius}
			if x.hot > 0 {
				t.Limit, t.Hot = &x.hot, t.Celsius >= x.hot
			}
			h.Temperatures = append(h.Temperatures, t)
		}
	}
	for i := range h.Drives {
		d := &h.Drives[i]
		name := "Drive " + d.Name
		if j := slices.IndexFunc(h.Temperatures, func(t api.HardwareTemperature) bool { return t.Name == name }); j >= 0 {
			v := h.Temperatures[j].Celsius // a copy, because the list gets sorted
			d.Celsius = &v
		} else if d.Celsius != nil {
			h.Temperatures = append(h.Temperatures, api.HardwareTemperature{Name: name, Of: api.HardwareTemperatureOfDrive, Celsius: *d.Celsius})
		}
	}
	order := []api.HardwareTemperatureOf{api.HardwareTemperatureOfProcessor, api.HardwareTemperatureOfDrive, api.HardwareTemperatureOfPort, api.HardwareTemperatureOfMemory, api.HardwareTemperatureOfBoard}
	slices.SortStableFunc(h.Temperatures, func(a, b api.HardwareTemperature) int { return slices.Index(order, a.Of) - slices.Index(order, b.Of) })
	if last == nil {
		return
	}
	seconds := now.at.Sub(last.at).Seconds()
	for name, v := range now.energy {
		// The counter starts again from 0 every few minutes to hours.
		if old, ok := last.energy[name]; ok && v >= old && seconds > 0 {
			label := "Processor"
			if n, ok := strings.CutPrefix(name, "package-"); ok && len(now.energy) > 1 {
				label += " " + n
			} else if !ok {
				label = name
			}
			h.Readings = append(h.Readings, api.HardwareReading{Name: label, Unit: api.HardwareReadingUnitWatt, Value: *tidy((v - old) / seconds)})
		}
	}
	slices.SortStableFunc(h.Readings, func(a, b api.HardwareReading) int {
		if a.Unit != b.Unit {
			return -strings.Compare(string(a.Unit), string(b.Unit)) // power first
		}
		return natural(a.Name, b.Name)
	})
}

// fanChips are chips that no driver of Debian reads, by the name of the machine.
var fanChips = map[string]string{"MS-A2": "ITE IT5571"}

// explain tells what was found, and why there are no fans.
func (m *Monitor) explain(h *api.Hardware) {
	h.SensorChips, h.SensorDrivers = []string{}, []api.HardwareSensorDriver{}
	still := 0
	for _, dir := range m.glob("sys/class/hwmon/hwmon[0-9]*") {
		h.SensorChips = append(h.SensorChips, text(dir+"/name"))
		fans, _ := filepath.Glob(dir + "/fan*_input")
		still += len(fans)
	}
	slices.Sort(h.SensorChips)
	h.SensorChips = slices.Compact(h.SensorChips)
	for _, f := range m.glob(sensorsDir + "/*") {
		d := api.HardwareSensorDriver{Name: filepath.Base(f)}
		if s := text(f); s == "" {
			d.Loaded = true
		} else {
			d.Error = &s
		}
		h.SensorDrivers = append(h.SensorDrivers, d)
	}
	if len(h.Fans) > 0 {
		return
	}
	product := ""
	if h.Machine.Product != nil {
		product = *h.Machine.Product
	}
	why := "Linux found no chip here that measures fans. The machine may have none, or its chip has no driver in Debian."
	switch chip := fanChips[product]; {
	case h.Machine.Virtual:
		why = "Virtual machines have no fans."
	case still > 0:
		why = "None of the " + strconv.Itoa(still) + " fan connectors that Linux reads has turned since the start."
	case chip != "":
		why = "The fans of the " + product + " are on a chip (" + chip + ") for which Debian has no driver, so their speed can't be shown. Temperatures still tell when the cooling fails."
	}
	h.NoFans = &why
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
