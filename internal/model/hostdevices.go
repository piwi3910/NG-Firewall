package model

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// The beginning of what a host device names says how others get it.
const (
	// UsbDevice is a whole USB device, which one container or machine has for itself.
	UsbDevice = "usb:"
	// BluetoothDevice is a Bluetooth adapter on USB. BlueZ on the firewall lets several
	// containers use it. A machine gets the whole adapter.
	BluetoothDevice = "bluetooth:"
	// GpuDevice is a graphics processor on PCI, which several containers can compute on.
	GpuDevice = "gpu:"
)

var (
	hostDeviceRE = regexp.MustCompile(`^((usb|bluetooth):[0-9a-f]{4}:[0-9a-f]{4}(:[A-Za-z0-9._-]{1,64})?(@[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6})?|gpu:[0-9a-f]{4}:[0-9a-f]{4}(@[0-9a-f]{4,8}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])?)$`)
	devicePathRE = regexp.MustCompile(`^/dev(/[A-Za-z0-9_:+][A-Za-z0-9._:+-]*)+$`)
)

// HostDevices lists the devices of the firewall that containers and machines may use.
func HostDevices(c Config) []api.HostDevice { return List(c.HostDevices) }

// Shareable reports whether several containers can use d at the same time.
func Shareable(d api.HostDevice) bool { return IsBluetooth(d) || IsGpu(d) }

// IsBluetooth reports whether containers reach d through BlueZ on the firewall.
func IsBluetooth(d api.HostDevice) bool { return strings.HasPrefix(d.Device, BluetoothDevice) }

// IsGpu reports whether d is a graphics processor.
func IsGpu(d api.HostDevice) bool { return strings.HasPrefix(d.Device, GpuDevice) }

// DeviceUser is what has a host device: a container, one of its companions, or a machine.
type DeviceUser struct {
	Name    string // such as home-assistant, or unifi/db for a companion
	Path    string // another place for it in a container
	Machine bool
	Off     bool
	path    []string
}

// DeviceUsers lists who has each host device of c, by the name of the device.
func DeviceUsers(c Config) map[string][]DeviceUser {
	out := map[string][]DeviceUser{}
	for _, x := range Containers(c) {
		add := func(y api.ContainerCompanion, name string, where []string) {
			for _, d := range List(y.HostDevices) {
				out[d.Device] = append(out[d.Device], DeviceUser{Name: name, Path: Str(d.Path), Off: Bool(x.Disabled), path: append(slices.Clone(where), "hostDevices", d.Device)})
			}
		}
		add(MainProgram(x), x.Name, at("containers", x.Name))
		for _, y := range Companions(x) {
			add(y, x.Name+"/"+y.Name, at("containers", x.Name, "companions", y.Name))
		}
	}
	for _, x := range Machines(c) {
		for _, d := range List(x.HostDevices) {
			out[d] = append(out[d], DeviceUser{Name: x.Name, Machine: true, Off: Bool(x.Disabled), path: at("virtualMachines", x.Name, "hostDevices")})
		}
	}
	return out
}

// UsedDevices are the host devices of c that something has which is on.
func UsedDevices(c Config) []api.HostDevice {
	users := DeviceUsers(c)
	var out []api.HostDevice
	for _, d := range HostDevices(c) {
		if slices.ContainsFunc(users[d.Name], func(u DeviceUser) bool { return !u.Off }) {
			out = append(out, d)
		}
	}
	return out
}

// UsesBluetooth reports whether a container of c that is on uses Bluetooth of the firewall.
func UsesBluetooth(c Config) bool {
	users := DeviceUsers(c)
	return slices.ContainsFunc(HostDevices(c), func(d api.HostDevice) bool {
		return IsBluetooth(d) && slices.ContainsFunc(users[d.Name], func(u DeviceUser) bool { return !u.Off && !u.Machine })
	})
}

// UsesGpu reports whether something of c that is on computes on a graphics processor.
func UsesGpu(c Config) bool { return slices.ContainsFunc(UsedDevices(c), IsGpu) }

func (v *checker) hostDevices() {
	list := HostDevices(v.c)
	known := keys(v, "hostDevices", list, func(x api.HostDevice) string { return x.Name }, containerRE,
		"Use up to 31 small letters, digits and dashes, starting with a letter")
	same := map[string]string{}
	for _, x := range list {
		p := at("hostDevices", x.Name, "device")
		if !hostDeviceRE.MatchString(x.Device) {
			v.add(p, "%q is not a device. Take one from the list of connected devices, such as usb:10c4:ea60:0001", x.Device)
		} else if other, twice := same[x.Device]; twice {
			v.add(p, "%s is this device already", other)
		}
		same[x.Device] = x.Name
	}
	all := DeviceUsers(v.c)
	for _, name := range slices.Sorted(maps.Keys(all)) {
		users := all[name]
		d, ok := known[name]
		for i, u := range users {
			if !ok {
				v.add(u.path, "There is no host device named %q", name)
				continue
			}
			if u.Path != "" && (!devicePathRE.MatchString(u.Path) || path.Clean(u.Path) != u.Path || len(u.Path) > 200) {
				v.add(append(u.path, "path"), "%q is not a path of a device, such as /dev/ttyUSB0", u.Path)
			}
			if u.Path != "" && IsGpu(d) {
				v.add(append(u.path, "path"), "A GPU has no other path. Programs find it below /dev/dri")
			}
			if u.Machine && IsGpu(d) {
				v.add(u.path, "Only containers can use a GPU. They share it")
			}
			if u.Path != "" && IsBluetooth(d) {
				v.add(append(u.path, "path"), "A Bluetooth adapter has no path. Programs reach it over D-Bus")
			}
			for _, o := range users[:i] {
				switch {
				case o.Name == u.Name && o.Machine == u.Machine:
					v.add(u.path, "%q is listed twice", name)
				case u.Off || o.Off:
					// Whoever is off does not have it at the moment.
				case !Shareable(d):
					v.add(u.path, "%s already has %s, and only one can have it at a time", o.Name, name)
				case IsBluetooth(d) && (u.Machine || o.Machine):
					v.add(u.path, "%s already has %s, and a virtual machine has it for itself", o.Name, name)
				}
			}
		}
	}
}
