package hardware

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ptp"
)

const upsRules = `# This file is generated
#  Smart-UPS  - usbhid-ups
ATTR{idVendor}=="051d", ATTR{idProduct}=="0002", MODE="664", GROUP="nut"
#  T500  - bcmxcp_usb
ATTR{idVendor}=="03f0", ATTR{idProduct}=="1f01", MODE="664", GROUP="nut"
`

func bare(t *testing.T) (machine, *Monitor) {
	x, m, _ := example(t)
	m.units = true
	if err := os.RemoveAll(filepath.Join(x.root, "sys/block/md0")); err != nil {
		t.Fatal(err)
	}
	m.largest = func() (map[string]int, error) { return map[string]int{"eth0": 1500}, nil }
	m.drop = func() (map[int]bool, error) { return map[int]bool{3: false, 9: true}, nil }
	x.put(map[string]string{
		"usr/lib/udev/rules.d/62-nut-usbups.rules": upsRules,
		"sys/bus/usb/devices/1-1/idVendor":         "03f0\n", "sys/bus/usb/devices/1-1/idProduct": "1f01\n",
		"sys/class/tty/console/active": "tty0 ttyS0\n", "sys/class/tty/ttyS0/type": "4\n", "sys/class/tty/ttyS1/type": "0\n",
	})
	return x, m
}

func able(m *Monitor) string {
	var out []string
	for _, c := range m.Capabilities() {
		if c.Available {
			out = append(out, string(c.Name))
		} else if c.Reason == nil {
			out = append(out, "no reason for "+string(c.Name))
		}
	}
	return strings.Join(out, " ")
}

func full() model.Config {
	mobile, usb := api.InterfaceTypeMobile, api.UpsConnectionUsb
	return model.Config{
		Interfaces: []api.Interface{
			{Name: "eth0", Type: api.InterfaceTypeEthernet, Mtu: model.Ptr(9000)}, {Name: "eth7", Type: api.InterfaceTypeEthernet},
			{Name: "wwan0", Type: mobile}, {Name: "eth0.5", Type: api.InterfaceTypeVlan},
		},
		Ups: &api.Ups{Connection: &usb},
		TimeSources: &[]api.TimeSource{
			{Name: "gps", Type: api.TimeSourceTypeGps, Device: model.Ptr("/dev/ttyACM0"), PulseDevice: model.Ptr("/dev/pps0")},
			{Name: "off", Type: api.TimeSourceTypeClock, Device: model.Ptr("/dev/ptp0"), Disabled: model.Ptr(true)},
			{Name: "far", Type: api.TimeSourceTypeServer, Address: model.Ptr("time.example.com")},
		},
		DnsFilter: &api.DnsFilter{Enabled: model.Ptr(true)},
	}
}

func lacking(m *Monitor, c model.Config) string {
	var out []string
	for _, p := range m.Lacks(c) {
		out = append(out, strings.Join(p.Path, "."))
	}
	return strings.Join(out, " ")
}

func TestCapabilities(t *testing.T) {
	x, m := bare(t)
	// The memory in the example is 1 MB, and the UPS is one for another program.
	if s := able(m); s != "" {
		t.Errorf("a bare machine can do %q", s)
	}
	if s := lacking(m, full()); s != "interfaces.eth0.mtu interfaces.eth7 interfaces.wwan0 ups.connection timeSources.gps.device timeSources.gps.pulseDevice dnsFilter.enabled" {
		t.Errorf("lacks %q", s)
	}
	// Plugged in while it runs.
	x.put(map[string]string{
		"sys/bus/usb/devices/1-2/idVendor": "051d\n", "sys/bus/usb/devices/1-2/idProduct": "0002\n", "sys/bus/usb/devices/1-2/product": "Smart-UPS 750\n",
		"sys/class/net/wwan0/address": "\n", "sys/class/net/eth7/address": "\n", "sys/class/tty/ttyACM0/dev": "166:0\n", "dev/ttyACM0": "", "dev/pps0": "", "sys/class/net/wlan0/phy80211/name": "phy0\n",
		"sys/class/pps/pps0/name": "x\n", "sys/class/ptp/ptp0/clock_name": "x\n", "sys/block/sda/size": "20000000\n", "sys/block/sdb/size": "20000000\n",
		"proc/meminfo": "MemTotal: 1900000 kB\n",
	})
	x.link("sys/class/net/wwan0/device", "sys/devices/usb/modem")
	m.drop = func() (map[int]bool, error) { return map[int]bool{3: true}, nil }
	m.largest = func() (map[string]int, error) { return nil, errors.New("no answer") }
	m.stamps = func(port string) (ptp.Stamps, error) { return ptp.Stamps{Hardware: port == "wwan0"}, nil }
	if s := able(m); s != "mobile ups gps pulse clock ptp-hardware mirror early-drop modules wifi" {
		t.Errorf("a full machine can do %q", s)
	}
	i := slices.IndexFunc(m.Capabilities(), func(c api.Capability) bool { return c.Name == api.CapabilityNameUps })
	if f := m.Capabilities()[i].Found; len(f) != 1 || f[0] != "Smart-UPS 750" {
		t.Errorf("found %q", f)
	}
	if s := lacking(m, full()); s != "" {
		t.Errorf("still lacks %q", s)
	}
	// PTP works without the card, but not without the driver.
	c := model.Config{PtpServers: &[]api.PtpServer{{Interface: "wwan0"}, {Interface: "eth7"}}}
	if s := lacking(m, c); s != "ptpServers.eth7.interface" {
		t.Errorf("lacks %q for PTP", s)
	}
}

// What nobody can tell must not take a setting away.
func TestUnknownCounts(t *testing.T) {
	_, m, _ := example(t)
	m.units = true
	m.drop = func() (map[int]bool, error) { return nil, errors.New("an old kernel") }
	if s := able(m); !strings.Contains(s, "ups") || !strings.Contains(s, "early-drop") {
		t.Errorf("available %q", s)
	}
	m.units = false
	if s := lacking(m, full()); s != "" {
		t.Errorf("without services it judges %q", s)
	}
}

// The kernel of the test machine answers, whatever it says.
func TestAskKernel(t *testing.T) {
	if l, err := largest(); err != nil || l["lo"] != 0 && l["lo"] < 1500 {
		t.Errorf("%v %v", l, err)
	}
	if l, err := droppers(); err != nil {
		t.Logf("this kernel does not tell: %v", err)
	} else {
		t.Logf("drivers: %v", l)
	}
}

func TestVirtualMachinesNeedTheProcessor(t *testing.T) {
	x, m := bare(t)
	x.put(map[string]string{"proc/meminfo": "MemTotal: 8000000 kB\n"})
	c := model.Config{VirtualMachines: &[]api.VirtualMachine{{Name: "a", MemoryMb: model.Ptr(4096), Cpus: model.Ptr(1)}, {Name: "off", MemoryMb: model.Ptr(1 << 20), Disabled: model.Ptr(true)}}}
	if s := able(m); strings.Contains(s, "virtual-machines") {
		t.Errorf("without virtualization it can do %q", s)
	}
	if s := lacking(m, c); !strings.Contains(s, "virtualMachines.a") {
		t.Errorf("lacks %q", s)
	}
	x.put(map[string]string{"dev/kvm": ""})
	if s := able(m); !strings.Contains(s, "virtual-machines") {
		t.Errorf("can do %q", s)
	}
	if s := lacking(m, c); s != "" {
		t.Errorf("lacks %q", s)
	}
	(*c.VirtualMachines)[0].MemoryMb = model.Ptr(7000)
	if s := lacking(m, c); s != "virtualMachines.a.memoryMb" {
		t.Errorf("nothing is left for the firewall, and it lacks %q", s)
	}
}
