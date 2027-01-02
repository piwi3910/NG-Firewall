package hardware

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// usb plugs a device in. more are files below its directory.
func (m machine) usb(port, numbers, serial string, more map[string]string) {
	vendor, product, _ := strings.Cut(numbers, ":")
	dir := "sys/devices/pci/usb1/" + port + "/"
	files := map[string]string{"idVendor": vendor + "\n", "idProduct": product + "\n", "busnum": "1\n", "devnum": strings.ReplaceAll(port[2:], ".", "") + "\n",
		"dev": "189:" + strings.ReplaceAll(port[2:], ".", "") + "\n", "uevent": "DEVNAME=bus/usb/001/00" + port[2:] + "\n", "bDeviceClass": "00\n", "product": "Thing " + port + "\n"}
	if serial != "" {
		files["serial"] = serial + "\n"
	}
	for k, v := range more {
		files[k] = v
	}
	for k, v := range files {
		m.put(map[string]string{dir + k: v})
	}
	m.link("sys/bus/usb/devices/"+port, dir)
}

func TestGpus(t *testing.T) {
	x, m, _ := example(t)
	pci := func(at, vendor, class string) {
		d := "sys/bus/pci/devices/" + at + "/"
		x.put(map[string]string{d + "class": class + "\n", d + "vendor": "0x" + vendor + "\n", d + "device": "0x13c0\n"})
	}
	pci("0000:0a:00.0", "1002", "0x030000")
	pci("0000:0b:00.0", "10de", "0x030200")
	pci("0000:0c:00.0", "1a03", "0x030000") // the simple one of a server
	pci("0000:0d:00.0", "8086", "0x020000")
	x.put(map[string]string{"run/udev/data/+pci:0000:0a:00.0": "E:ID_VENDOR_FROM_DATABASE=AMD\nE:ID_MODEL_FROM_DATABASE=Raphael\n", "proc/cmdline": "ro nomodeset\n"})
	x.usb("1-1", "1002:13c0", "", nil) // the same numbers mean something else on USB
	c := model.Config{HostDevices: &[]api.HostDevice{{Name: "gpu", Device: "gpu:1002:13c0"}}}
	status := func() api.HostDeviceStatus {
		for _, s := range m.HostDeviceStatus(c) {
			if model.Str(s.Name) == "gpu" {
				return s
			}
		}
		t.Fatal("it is not in the list")
		return api.HostDeviceStatus{}
	}
	if all := m.HostDevices(c); len(all) != 3 {
		t.Errorf("%+v", all)
	}
	if s := status(); s.Title != "AMD Raphael" || !s.Shared || !s.ForContainers || s.ForVirtualMachines || !strings.Contains(*s.Message, "when a container uses it") {
		t.Errorf("%+v", s)
	}
	c.Containers = &[]api.Container{{Name: "frigate", HostDevices: &[]api.ContainerDevice{{Device: "gpu"}}}}
	if s := status(); !strings.Contains(*s.Message, "Restart the firewall") {
		t.Errorf("%+v", s)
	}
	x.put(map[string]string{"sys/bus/pci/devices/0000:0a:00.0/drm/renderD128/dev": "226:128\n", "sys/class/kfd/kfd/dev": "510:0\n"})
	if s := status(); s.Message != nil || strings.Join(s.Files, " ") != "/dev/dri/renderD128 /dev/kfd" {
		t.Errorf("%+v", s)
	}
}

func TestHostDevices(t *testing.T) {
	x, m, _ := example(t)
	x.put(map[string]string{"dev/ttyUSB0": "", "proc/1/mountinfo": "30 1 8:1 / /var rw - ext4 /dev/sda1 rw\n"})
	tty := map[string]string{"1:1.0/bInterfaceClass": "ff\n", "1:1.0/ttyUSB0/tty/ttyUSB0/dev": "188:0\n", "1:1.0/ttyUSB0/tty/ttyUSB0/uevent": "DEVNAME=ttyUSB0\n"}
	x.usb("1-1", "10c4:ea60", "0001", tty)
	x.link("sys/devices/pci/usb1/1-1/1:1.0/ttyUSB0/tty/ttyUSB0/subsystem", "sys/class/tty")
	x.link("dev/serial/by-id/usb-Thing", "dev/real")
	bluetooth := map[string]string{"a/bInterfaceClass": "e0\n", "a/bInterfaceSubClass": "01\n", "a/bInterfaceProtocol": "01\n"}
	x.usb("1-2", "0a12:0001", "", bluetooth)
	x.usb("1-3", "0a12:0001", "", bluetooth)
	x.usb("1-4", "0781:5567", "AB CD/1", map[string]string{"a/bInterfaceClass": "08\n", "a/block/sda/dev": "8:0\n", "a/block/sda/uevent": "DEVNAME=sda\n", "a/block/sda/sda1/dev": "8:1\n", "a/block/sda/sda1/uevent": "DEVNAME=sda1\n"})
	x.link("sys/devices/pci/usb1/1-4/a/block/sda/subsystem", "sys/block")
	x.link("sys/devices/pci/usb1/1-4/a/block/sda/sda1/subsystem", "sys/block")
	x.usb("1-5", "1a6e:089a", "", nil)
	x.usb("1-6", "0bda:8153", "77", map[string]string{"a/net/wan0/ifindex": "9\n"})
	x.usb("1-7", "046d:c31c", "", map[string]string{"a/bInterfaceClass": "03\n", "a/bInterfaceProtocol": "01\n"})
	x.usb("1-8", "1d6b:0002", "", map[string]string{"bDeviceClass": "09\n"})
	c := model.Config{Interfaces: []api.Interface{{Name: "wan0", Type: api.InterfaceTypeEthernet}}}
	by := map[string]HostDevice{}
	all := m.HostDevices(c)
	for _, d := range all {
		by[d.Port] = d
	}
	for port, want := range map[string]struct {
		id, held, notContained string
		kind                   api.HostDeviceStatusKind
	}{
		"1-1": {"usb:10c4:ea60:0001", "", "", api.HostDeviceStatusKindSerial},
		"1-2": {"bluetooth:0a12:0001@1-2", "", "", api.HostDeviceStatusKindBluetooth},
		"1-3": {"bluetooth:0a12:0001@1-3", "", "", api.HostDeviceStatusKindBluetooth},
		"1-4": {"usb:0781:5567:AB_CD_1", "its data", "mount", api.HostDeviceStatusKindStorage},
		"1-5": {"usb:18d1:9302", "", "", api.HostDeviceStatusKindAccelerator},
		"1-6": {"usb:0bda:8153:77", "interface wan0", "network", api.HostDeviceStatusKindNetwork},
		"1-7": {"usb:046d:c31c", "", "keyboard", api.HostDeviceStatusKindInput},
	} {
		d := by[port]
		if d.ID != want.id || d.Kind != want.kind || (d.Held == "") != (want.held == "") || !strings.Contains(d.Held, want.held) || (d.NotContained == "") != (want.notContained == "") || !strings.Contains(d.NotContained, want.notContained) {
			t.Errorf("%s is %+v", port, d)
		}
		if got, ok, _ := FindDevice(all, d.ID); !ok || got.Port != port {
			t.Errorf("%s finds the one at %q", d.ID, got.Port)
		}
	}
	if len(all) != 7 {
		t.Errorf("%d devices, and a hub is none", len(all))
	}
	if f := by["1-1"].Files; len(f) != 2 || f[1].Path != "/dev/ttyUSB0" || f[1].Major != 188 {
		t.Errorf("the files are %+v", f)
	}
	if _, ok, several := FindDevice(all, "bluetooth:0a12:0001"); ok || !several {
		t.Error("it takes one of two that are the same")
	}

	c.HostDevices = &[]api.HostDevice{{Name: "stick", Device: "usb:10c4:ea60:0001"}, {Name: "drive", Device: "usb:0781:5567:AB_CD_1"}, {Name: "keys", Device: "usb:046d:c31c"}, {Name: "gone", Device: "usb:1111:2222"}}
	c.Containers = &[]api.Container{{Name: "a", HostDevices: &[]api.ContainerDevice{{Device: "stick"}, {Device: "drive"}, {Device: "keys"}, {Device: "gone"}}}}
	var bad []string
	m.lacksDevices(c, func(p []string, _ string, _ ...any) { bad = append(bad, p[1]) })
	if strings.Join(bad, " ") != "drive keys" {
		t.Errorf("it refuses %v", bad)
	}
	var gone, stick api.HostDeviceStatus
	for _, s := range m.HostDeviceStatus(c) {
		switch model.Str(s.Name) {
		case "gone":
			gone = s
		case "stick":
			stick = s
		}
	}
	if gone.Connected || gone.Message == nil || !stick.Connected || !stick.ForContainers || len(stick.UsedBy) != 1 || len(stick.Files) < 2 {
		t.Errorf("%+v, %+v", gone, stick)
	}
}
