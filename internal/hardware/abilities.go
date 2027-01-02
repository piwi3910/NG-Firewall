package hardware

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// This file says what the machine can do, so that nobody is offered a setting
// that has no effect here. Everything is looked up again each time: it costs a
// few files, and a modem or a UPS can be plugged in while the firewall runs.
// What cannot be found out counts as available, because hiding something that
// works is worse than offering something that does not.

// modulesNeed is the memory below which Kubernetes and one module do not fit
// next to the firewall itself, see docs/modules.md. Machines sold with 2 GB have a
// bit less for Linux.
const modulesNeed = 1500 << 20

// Capabilities tells what the machine can do.
func (m *Monitor) Capabilities() []api.Capability {
	var out []api.Capability
	add := func(name api.CapabilityName, title string, available bool, found []string, reason string) {
		c := api.Capability{Name: name, Title: title, Available: available || !m.units, Found: found}
		if c.Found == nil {
			c.Found = []string{}
		}
		if !c.Available {
			c.Reason = &reason
		}
		out = append(out, c)
	}
	modems := m.modems()
	add(api.CapabilityNameMobile, "Internet over 4G or 5G", len(modems) > 0, modems, "No modem is connected")
	batteries, known := m.batteries()
	add(api.CapabilityNameUps, "UPS (battery backup) on a USB cable", len(batteries) > 0 || !known, batteries, "No UPS that the firewall knows is connected with USB. One with its own network card, or that another machine shares, works")
	serial := m.serialPorts()
	add(api.CapabilityNameGps, "Time from a GPS receiver", len(serial) > 0, serial, "There is no serial port, and no USB device with one")
	pulses := m.devices("sys/class/pps/pps*")
	add(api.CapabilityNamePulse, "Time from a pulse each second (PPS)", len(pulses) > 0, pulses, "No device with a pulse was found")
	clocks := m.devices("sys/class/ptp/ptp*")
	add(api.CapabilityNameClock, "Time from a hardware clock (PTP)", len(clocks) > 0, clocks, "No network card or virtual machine gives a clock")
	var exact []string
	for _, dir := range m.glob("sys/class/net/*") {
		// Only real ports. A VLAN says what its port can do.
		if name := filepath.Base(dir); isPort(dir) {
			if s, err := m.stamps(name); err == nil && s.Hardware {
				exact = append(exact, name)
			}
		}
	}
	add(api.CapabilityNamePtpHardware, "Time stamps in the network card, for PTP", len(exact) > 0, exact, "No network card here does it. PTP then works with time stamps of the kernel, which is less exact")
	drives, mirrored := m.wholeDrives()
	add(api.CapabilityNameMirror, "Everything on two drives", len(drives) > 1 || mirrored, drives, "There is only one drive")
	cards, known := m.droppers()
	add(api.CapabilityNameEarlyDrop, "Network cards that drop blocked senders themselves", len(cards) > 0 || !known, cards, "No driver of the network cards here can do it. The firewall rules drop them")
	memory := m.memory().Total
	add(api.CapabilityNameModules, "Modules and containers", memory == 0 || memory >= modulesNeed, nil, tooLittle(memory))
	add(api.CapabilityNameVirtualMachines, "Virtual machines", m.virtualizes() && (memory == 0 || memory >= modulesNeed), nil, m.noMachines(memory))
	var radios []string
	for _, p := range m.glob("sys/class/net/*/phy80211") {
		radios = append(radios, filepath.Base(filepath.Dir(p)))
	}
	add(api.CapabilityNameWifi, "Wi-Fi", len(radios) > 0, radios, "There is no Wi-Fi card that works")
	return out
}

// virtualizes reports whether the processor helps to run virtual machines. Without that
// they would be far too slow. /proc/misc also has the device when nobody opened it yet.
func (m *Monitor) virtualizes() bool {
	return exists(m.path("dev/kvm")) || slices.Contains(strings.Fields(text(m.path("proc/misc"))), "kvm")
}

func (m *Monitor) noMachines(memory int64) string {
	if m.virtualizes() {
		return tooLittle(memory)
	}
	return "The processor does not help with it, or that is switched off in the BIOS. Look there for Intel VT-x, AMD-V or SVM"
}

func tooLittle(memory int64) string {
	return fmt.Sprintf("They need a firewall with 2 GB of memory or more. This one has %.1f GB", float64(memory)/(1<<30))
}

// modems lists the network interfaces of modems.
func (m *Monitor) modems() []string {
	var out []string
	for _, dir := range m.glob("sys/class/net/*") {
		if modem(dir) {
			out = append(out, filepath.Base(dir))
		}
	}
	return out
}

func modem(dir string) bool {
	return strings.HasPrefix(filepath.Base(dir), "ww") && exists(dir+"/device") || strings.Contains(text(dir+"/uevent"), "DEVTYPE=wwan")
}

// batteries lists the UPSes on USB. NUT brings a list of those it knows, and
// does not try others. Without that list, nothing is known.
func (m *Monitor) batteries() (found []string, known bool) {
	ours := m.batteryIDs()
	for _, dir := range m.glob("sys/bus/usb/devices/*") {
		id := text(dir+"/idVendor") + ":" + text(dir+"/idProduct")
		if ours[id] {
			name := strings.TrimSpace(text(dir+"/manufacturer") + " " + text(dir+"/product"))
			if name == "" {
				name = "USB device " + id
			}
			found = append(found, name)
		}
	}
	return found, len(ours) > 0
}

// batteryIDs are the vendors and products of the UPSes that the firewall can use.
func (m *Monitor) batteryIDs() map[string]bool {
	ours := map[string]bool{}
	for _, f := range m.glob("usr/lib/udev/rules.d/*nut-usbups.rules") {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		about := ""
		for l := range strings.Lines(string(b)) {
			if strings.HasPrefix(l, "#") {
				about = l
				continue
			}
			vendor, product := quoted(l, "ATTR{idVendor}=="), quoted(l, "ATTR{idProduct}==")
			// The comment names the program. The firewall offers these two.
			if vendor != "" && product != "" && (strings.Contains(about, string(api.UpsDriverUsbhidUps)) || strings.Contains(about, string(api.UpsDriverNutdrvQx))) {
				ours[vendor+":"+product] = true
			}
		}
	}
	return ours
}

// quoted returns the text in quotes that follows key.
func quoted(line, key string) string {
	_, rest, ok := strings.Cut(line, key+`"`)
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(rest, `"`)
	return v
}

// serialPorts lists the ports that a receiver can be on. Whether it is, only
// shows when it is tried.
func (m *Monitor) serialPorts() []string {
	var out []string
	consoles := strings.Fields(text(m.path("sys/class/tty/console/active")))
	for _, p := range m.glob("sys/class/tty/tty*") {
		name := filepath.Base(p)
		if slices.Contains(consoles, name) {
			continue
		}
		// Linux makes some for ports that are not there. Those have no type.
		if t := text(p + "/type"); strings.HasPrefix(name, "ttyUSB") || strings.HasPrefix(name, "ttyACM") || t != "" && t != "0" {
			out = append(out, "/dev/"+name)
		}
	}
	return out
}

func (m *Monitor) devices(pattern string) []string {
	var out []string
	for _, p := range m.glob(pattern) {
		out = append(out, "/dev/"+filepath.Base(p))
	}
	return out
}

// wholeDrives lists the drives, and says whether there is a mirror already. One
// that lost a drive must stay in sight.
func (m *Monitor) wholeDrives() (drives []string, mirrored bool) {
	for _, dir := range m.glob("sys/block/*") {
		name := filepath.Base(dir)
		if strings.HasPrefix(name, "md") && integer(dir+"/size") > 0 {
			mirrored = true
		}
		// As small as in the list of drives, which leaves out card readers without a card.
		if driveName.MatchString(name) && integer(dir+"/size") >= 1<<30/512 && text(dir+"/ro") != "1" {
			drives = append(drives, name)
		}
	}
	return drives, mirrored
}

func (m *Monitor) droppers() (cards []string, known bool) {
	can, err := m.drop()
	if err != nil {
		return nil, false // an old kernel does not tell
	}
	for _, dir := range m.glob("sys/class/net/*") {
		if n, _ := strconv.Atoi(text(dir + "/ifindex")); isPort(dir) && can[n] {
			cards = append(cards, filepath.Base(dir))
		}
	}
	return cards, true
}

// Lacks lists what c asks of hardware that is not there. Each says what to do.
func (m *Monitor) Lacks(c model.Config) []api.Problem {
	if !m.units {
		return nil
	}
	var out []api.Problem
	add := func(path []string, format string, args ...any) {
		out = append(out, api.Problem{Path: path, Message: fmt.Sprintf(format, args...)})
	}
	most, _ := m.largest()
	mtus := model.MTUs(c)
	for _, i := range c.Interfaces {
		there := exists(m.path("sys/class/net/" + i.Name))
		switch {
		case i.Type == api.InterfaceTypeMobile && !there:
			add([]string{"interfaces", i.Name}, "There is no modem %s in this firewall. %s", i.Name, connected(m.modems(), "Connect it first"))
		case i.Type == api.InterfaceTypeEthernet && !there:
			add([]string{"interfaces", i.Name}, "There is no network port %s in this firewall", i.Name)
		case i.Type == api.InterfaceTypeEthernet && mtus[i.Name] > 0:
			if n := most[i.Name]; n > 0 && mtus[i.Name] > n {
				add([]string{"interfaces", i.Name, "mtu"}, "This network card can send packets of up to %d bytes. This interface, or one on top of it, needs %d", n, mtus[i.Name])
			}
		}
	}
	for _, i := range c.Interfaces {
		most := int(integer(m.path("sys/class/net/" + i.Name + "/device/sriov_totalvfs")))
		if n := i.VirtualFunctions; n == nil || *n <= most || !exists(m.path("sys/class/net/"+i.Name)) {
			continue
		}
		if most > 0 {
			add([]string{"interfaces", i.Name, "virtualFunctions"}, "The network card can make %d virtual functions for this port", most)
		} else {
			add([]string{"interfaces", i.Name, "virtualFunctions"}, "The network card of this port can't make virtual functions. It needs one with SR-IOV, which some computers have to allow in the BIOS")
		}
	}
	if model.HasUpsCable(c) {
		if found, known := m.batteries(); known && len(found) == 0 {
			add([]string{"ups", "connection"}, "No UPS that the firewall knows is connected with USB. Connect it first")
		}
	}
	precise := func(list, entry, name string) {
		if s, err := m.stamps(name); err == nil && !s.Hardware && !s.Software {
			add([]string{list, entry, "interface"}, "PTP can't work on %s, because its driver does not tell when a packet leaves", name)
		}
	}
	for _, s := range model.TimeSources(c) {
		if model.AsksServer(s) {
			continue
		}
		if s.Type == api.TimeSourceTypePtp {
			precise("timeSources", s.Name, model.Str(s.Interface))
		}
		for _, x := range []struct {
			field string
			path  *string
		}{{"device", s.Device}, {"pulseDevice", s.PulseDevice}} {
			if d := model.Str(x.path); d != "" && !exists(m.path(d)) {
				add([]string{"timeSources", s.Name, x.field}, "There is no %s in this firewall. Connect the device first", d)
			}
		}
	}
	for _, s := range model.PtpServers(c) {
		precise("ptpServers", s.Interface, s.Interface)
	}
	if memory := m.memory().Total; memory > 0 && memory < modulesNeed {
		why := tooLittle(memory)
		if len(model.IpsModes(c)) > 0 {
			add([]string{"ips", "enabled"}, "Modules do not fit. %s", why)
		}
		if model.DnsFiltering(c) {
			add([]string{"dnsFilter", "enabled"}, "Modules do not fit. %s", why)
		}
		if _, on := model.AiGateway(c); on {
			add([]string{"aiGateway", "enabled"}, "Modules do not fit. %s", why)
		}
		if model.BacksUpWorkloads(c) {
			add([]string{"workloadBackup"}, "Modules do not fit. %s", why)
		}
		for _, x := range model.Containers(c) {
			if !model.Bool(x.Disabled) {
				add([]string{"containers", x.Name}, "Containers do not fit. %s", why)
			}
		}
	}
	m.lacksForMachines(c, add)
	m.lacksDevices(c, add)
	return out
}

// keep is the memory that virtual machines have to leave to the firewall, and around
// what one needs besides its own.
const (
	keep   = 2 << 30
	around = 250 << 20
)

func (m *Monitor) lacksForMachines(c model.Config, add func(path []string, format string, args ...any)) {
	if !model.RunsMachines(c) {
		return
	}
	memory, need := m.memory().Total, int64(0)
	for _, x := range model.Machines(c) {
		if model.Bool(x.Disabled) {
			continue
		}
		at := []string{"virtualMachines", x.Name}
		if !m.virtualizes() {
			add(at, "Virtual machines do not work here. %s", m.noMachines(memory))
			continue
		}
		if n := runtime.NumCPU(); model.Processors(x) > n {
			add(append(at, "cpus"), "This firewall has %d processors", n)
		}
		need += int64(model.MemoryMb(x))<<20 + around
		if memory > 0 && need > memory-keep {
			add(append(at, "memoryMb"), "The virtual machines that are on need %.1f GB. This firewall has %.1f GB and keeps 2 GB for itself", float64(need)/(1<<30), float64(memory)/(1<<30))
		}
	}
}

func connected(found []string, otherwise string) string {
	if len(found) == 0 {
		return otherwise
	}
	return "There is " + strings.Join(found, " and ")
}
