package hardware

import (
	"cmp"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// HostDevice is a device that a container or a virtual machine could have.
type HostDevice struct {
	ID     string // as in the configuration, such as usb:10c4:ea60:0001
	Title  string
	Kind   api.HostDeviceStatusKind
	Serial string
	Port   string // such as 1-2.3
	// Stamp is another one each time the device is plugged in. Files can change without
	// that, because a driver comes later, or goes when a program takes its place.
	Stamp string
	Files []DeviceFile
	// Bus and Number are how Linux counts it among the USB devices at the moment.
	Bus, Number int
	// Held is why nobody can have it: the firewall needs it itself.
	Held string
	// NotContained is why no container can have it, although a machine can.
	NotContained string

	// Model has the numbers of maker and product, and Mark the serial number as it is in ID.
	Model, Mark string
}

// DeviceFile is what programs open to use a device.
type DeviceFile struct {
	Path         string // such as /dev/ttyUSB0
	Major, Minor uint32
	Links        []string // other names, such as those below /dev/serial/by-id
}

// The Coral changes its numbers when the first program loads its firmware.
const coral = "18d1:9302"

var (
	usbDeviceRE = regexp.MustCompile(`^[0-9]+-[0-9]+(\.[0-9]+)*$`)
	strange     = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	sameDevice  = map[string]string{"1a6e:089a": coral}
	// What the classes of USB do not tell.
	deviceNames = map[string]string{coral: "Google Coral USB Accelerator"}
	deviceKinds = map[string]api.HostDeviceStatusKind{
		coral:       api.HostDeviceStatusKindAccelerator,
		"0bda:2832": api.HostDeviceStatusKindTuner, "0bda:2838": api.HostDeviceStatusKindTuner,
	}
)

// HostDevices lists what is connected. c says what the firewall itself uses.
func (m *Monitor) HostDevices(c model.Config) []HostDevice {
	links := m.links()
	var out []HostDevice
	for _, dir := range m.glob("sys/bus/usb/devices/*") {
		port := filepath.Base(dir)
		at, err := filepath.EvalSymlinks(dir)
		if err != nil || !usbDeviceRE.MatchString(port) || text(at+"/bDeviceClass") == "09" {
			continue // a hub, or one function of a device
		}
		id := text(at+"/idVendor") + ":" + text(at+"/idProduct")
		if len(id) != 9 {
			continue // it was unplugged a moment ago
		}
		if x := sameDevice[id]; x != "" {
			id = x
		}
		d := HostDevice{Port: port, Serial: text(at + "/serial"), Title: m.usbTitle(at, id), Model: id}
		d.Mark = strings.Trim(strange.ReplaceAllString(d.Serial, "_"), "_")
		d.Mark = d.Mark[:min(len(d.Mark), 64)]
		d.Bus, _ = strconv.Atoi(text(at + "/busnum"))
		d.Number, _ = strconv.Atoi(text(at + "/devnum"))
		d.Stamp = fmt.Sprintf("%s %d", port, d.Number)
		m.inside(&d, at, c)
		for i := range d.Files {
			d.Files[i].Links = links[d.Files[i].Path]
		}
		out = append(out, d)
	}
	out = append(out, m.gpus()...)
	for i := range out {
		d := &out[i]
		prefix := model.UsbDevice
		if d.Kind == api.HostDeviceStatusKindBluetooth {
			prefix = model.BluetoothDevice
		} else if d.Kind == api.HostDeviceStatusKindGpu {
			prefix = model.GpuDevice
		}
		same := func(serial bool) bool {
			return slices.ContainsFunc(out, func(o HostDevice) bool {
				return o.Port != d.Port && o.Model == d.Model && (o.Kind == api.HostDeviceStatusKindGpu) == (d.Kind == api.HostDeviceStatusKindGpu) && (!serial || o.Mark == d.Mark)
			})
		}
		d.ID = prefix + d.Model
		switch {
		case d.Mark != "" && !same(true):
			d.ID += ":" + d.Mark
		case d.Mark != "" || same(false):
			// Cheap ones all have the same serial number, or none.
			d.ID += "@" + d.Port
		}
	}
	slices.SortFunc(out, func(a, b HostDevice) int {
		return cmp.Or(strings.Compare(a.Title, b.Title), strings.Compare(a.ID, b.ID))
	})
	return out
}

// FindDevice returns the one of l that id means. several says that it fits more than one.
func FindDevice(l []HostDevice, id string) (d HostDevice, ok, several bool) {
	id, port, _ := strings.Cut(id, "@")
	parts := strings.SplitN(id, ":", 4)
	if len(parts) < 3 {
		return d, false, false
	}
	n := 0
	for _, x := range l {
		// Without its driver a Bluetooth adapter is still one, so only the numbers count.
		// PCI and USB count their makers apart.
		if x.Model == parts[1]+":"+parts[2] && (x.Kind == api.HostDeviceStatusKindGpu) == (parts[0]+":" == model.GpuDevice) && (len(parts) == 3 || x.Mark == parts[3]) && (port == "" || x.Port == port) {
			d = x
			n++
		}
	}
	if n != 1 {
		return HostDevice{}, false, n > 1
	}
	return d, true, false
}

func (m *Monitor) usbTitle(dir, id string) string {
	if s := deviceNames[id]; s != "" {
		return s
	}
	return m.known("c"+text(dir+"/dev"), text(dir+"/manufacturer"), text(dir+"/product"), "USB device "+id)
}

// known names a device. The database of udev knows many that say nothing themselves.
func (m *Monitor) known(file, vendor, product, otherwise string) string {
	b, _ := os.ReadFile(m.path("run/udev/data/" + file))
	for l := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		if k == "E:ID_VENDOR_FROM_DATABASE" && vendor == "" {
			vendor = v
		} else if k == "E:ID_MODEL_FROM_DATABASE" && product == "" {
			product = v
		}
	}
	if product == "" {
		product = otherwise
	}
	if vendor == "" || strings.HasPrefix(strings.ToLower(product), strings.ToLower(vendor)) {
		return words(product)
	}
	return words(vendor + " " + product)
}

// links returns the names that udev gives to files, by what they lead to.
func (m *Monitor) links() map[string][]string {
	out := map[string][]string{}
	for _, l := range append(m.glob("dev/serial/by-id/*"), m.glob("dev/v4l/by-id/*")...) {
		if to, err := filepath.EvalSymlinks(l); err == nil {
			to = "/" + strings.TrimPrefix(strings.TrimPrefix(to, m.root), "/")
			out[to] = append(out[to], "/"+strings.TrimPrefix(strings.TrimPrefix(l, m.root), "/"))
		}
	}
	return out
}

// inside looks at all that Linux made of the device in dir: its functions, its files, and
// what of it the firewall uses.
func (m *Monitor) inside(d *HostDevice, dir string, c model.Config) {
	d.Kind = api.HostDeviceStatusKindOther
	kind := func(k api.HostDeviceStatusKind) {
		if d.Kind == api.HostDeviceStatusKindOther {
			d.Kind = k
		}
	}
	held := func(format string, a ...any) {
		if d.Held == "" {
			d.Held = fmt.Sprintf(format, a...)
		}
	}
	keyboard, classes := false, map[string]bool{}
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil //nolint:nilerr // it was unplugged a moment ago
		}
		here := filepath.Dir(p)
		switch e.Name() {
		case "bInterfaceClass":
			class := text(p)
			classes[class] = true
			if class == "e0" && text(here+"/bInterfaceSubClass") == "01" && text(here+"/bInterfaceProtocol") == "01" {
				classes["bluetooth"] = true
			}
			keyboard = keyboard || class == "03" && text(here+"/bInterfaceProtocol") == "01"
		case "ifindex":
			name := filepath.Base(here)
			classes["network"] = true
			if _, ours := model.FindInterface(c, name); ours {
				held("It is the interface %s of the firewall", name)
			}
		case "dev":
			file, subsystem := "", ""
			for l := range strings.Lines(text(here + "/uevent")) {
				if s, ok := strings.CutPrefix(strings.TrimSpace(l), "DEVNAME="); ok {
					file = "/dev/" + s
				}
			}
			if s, err := os.Readlink(here + "/subsystem"); err == nil {
				subsystem = filepath.Base(s)
			}
			var major, minor uint32
			if _, err := fmt.Sscanf(text(p), "%d:%d", &major, &minor); err != nil || file == "" {
				return nil //nolint:nilerr // not a file of a device
			}
			if subsystem == "block" {
				classes["08"] = true
				if s := m.mounted(here, major, minor); s != "" {
					held("%s", s)
				}
				return nil
			}
			classes[subsystem] = true
			d.Files = append(d.Files, DeviceFile{Path: file, Major: major, Minor: minor})
		}
		return nil
	})
	slices.SortFunc(d.Files, func(a, b DeviceFile) int { return strings.Compare(a.Path, b.Path) })
	if k := deviceKinds[d.Model]; k != "" {
		kind(k)
	}
	for _, x := range []struct {
		class string
		kind  api.HostDeviceStatusKind
	}{
		{"bluetooth", api.HostDeviceStatusKindBluetooth}, {"network", api.HostDeviceStatusKindNetwork}, {"08", api.HostDeviceStatusKindStorage},
		{"tty", api.HostDeviceStatusKindSerial}, {"0e", api.HostDeviceStatusKindCamera}, {"dvb", api.HostDeviceStatusKindTuner},
		{"01", api.HostDeviceStatusKindAudio}, {"07", api.HostDeviceStatusKindPrinter}, {"0b", api.HostDeviceStatusKindSmartCard}, {"03", api.HostDeviceStatusKindInput},
	} {
		if classes[x.class] {
			kind(x.kind)
		}
	}
	switch {
	case d.Kind == api.HostDeviceStatusKindNetwork:
		d.NotContained = "Containers cannot use network cards. Add it as an interface of the firewall, or give it to a virtual machine"
	case d.Kind == api.HostDeviceStatusKindStorage:
		d.NotContained = "Containers cannot mount a drive. A virtual machine can"
	case keyboard:
		// What somebody types on the console, such as a password, would be readable.
		d.NotContained = "It is a keyboard, so a container could read what is typed on the console of the firewall"
	}
	if model.HasUpsCable(c) && m.batteryIDs()[d.Model] {
		held("It is the UPS of the firewall")
	}
	for _, s := range model.TimeSources(c) {
		for _, f := range []string{model.Str(s.Device), model.Str(s.PulseDevice)} {
			if to, err := filepath.EvalSymlinks(m.path(f)); f != "" && err == nil {
				f = "/" + strings.TrimPrefix(strings.TrimPrefix(to, m.root), "/")
			}
			if slices.ContainsFunc(d.Files, func(x DeviceFile) bool { return x.Path == f }) {
				held("The time source %s uses it", s.Name)
			}
		}
	}
	consoles := strings.Fields(text(m.path("sys/class/tty/console/active")))
	for _, f := range d.Files {
		if slices.Contains(consoles, strings.TrimPrefix(f.Path, "/dev/")) {
			held("It is a console of the firewall")
		}
	}
}

// mounted says why the drive or partition in dir is in use, or nothing.
func (m *Monitor) mounted(dir string, major, minor uint32) string {
	if l, _ := os.ReadDir(dir + "/holders"); len(l) > 0 {
		return "The firewall has its data on it"
	}
	number, file := fmt.Sprintf("%d:%d", major, minor), "/dev/"+filepath.Base(dir)
	for l := range strings.Lines(text(m.path("proc/1/mountinfo"))) {
		f := strings.Fields(l)
		// Btrfs has numbers of its own, but names the drive.
		if len(f) > 2 && f[2] == number || slices.Contains(f, file) {
			return "The firewall has its data on it"
		}
	}
	for l := range strings.Lines(text(m.path("proc/swaps"))) {
		if strings.HasPrefix(l, file+" ") {
			return "The firewall has its data on it"
		}
	}
	return ""
}

// HostDeviceStatus lists the devices that are connected, and those of c that are not.
func (m *Monitor) HostDeviceStatus(c model.Config) []api.HostDeviceStatus {
	all, users, out := m.HostDevices(c), model.DeviceUsers(c), []api.HostDeviceStatus{}
	named := map[string]api.HostDevice{}
	for _, x := range model.HostDevices(c) {
		d, ok, several := FindDevice(all, x.Device)
		if ok && named[d.ID].Name == "" {
			named[d.ID] = x
			continue
		}
		s := api.HostDeviceStatus{Name: &x.Name, Device: x.Device, Title: cmp.Or(model.Str(x.Description), x.Device), Kind: api.HostDeviceStatusKindOther, Files: []string{}, UsedBy: names(users[x.Name]), Shared: model.Shareable(x)}
		switch {
		case ok:
			s.Message = model.Ptr("It is the same device as " + named[d.ID].Name)
		case several:
			s.Message = model.Ptr("Several connected devices are like this. Choose the one at the right port from the list")
		default:
			s.Message = model.Ptr("It is not connected")
		}
		out = append(out, s)
	}
	for _, d := range all {
		s := api.HostDeviceStatus{Device: d.ID, Title: d.Title, Kind: d.Kind, Serial: some(d.Serial), Port: &d.Port, Connected: true, Files: []string{}, UsedBy: []string{},
			Shared: d.Kind == api.HostDeviceStatusKindBluetooth, ForContainers: d.Held == "" && d.NotContained == "", ForVirtualMachines: d.Held == ""}
		if x, ok := named[d.ID]; ok {
			s.Name, s.UsedBy, s.Device = &x.Name, names(users[x.Name]), x.Device
		}
		if why := cmp.Or(d.Held, d.NotContained); why != "" {
			s.Message = &why
		}
		if d.Kind == api.HostDeviceStatusKindGpu {
			s.Shared, s.ForVirtualMachines = true, false
			if s.Message == nil && len(d.Files) == 0 {
				s.Message = model.Ptr(m.driverless(d, len(s.UsedBy) > 0))
			}
		}
		if d.Kind != api.HostDeviceStatusKindBluetooth {
			for _, f := range d.Files {
				s.Files = append(append(s.Files, f.Path), f.Links...)
			}
		}
		out = append(out, s)
	}
	return out
}

func names(l []model.DeviceUser) []string {
	out := []string{}
	for _, u := range l {
		if !u.Off {
			out = append(out, u.Name)
		}
	}
	return out
}

// lacksDevices says which host devices of c cannot be given to what has them. One that is
// only unplugged is no reason to refuse, because the app goes on without it.
func (m *Monitor) lacksDevices(c model.Config, add func(path []string, format string, args ...any)) {
	used := model.UsedDevices(c)
	if len(used) == 0 {
		return
	}
	all, users := m.HostDevices(c), model.DeviceUsers(c)
	for _, x := range used {
		d, ok, several := FindDevice(all, x.Device)
		at := []string{"hostDevices", x.Name, "device"}
		contained := slices.ContainsFunc(users[x.Name], func(u model.DeviceUser) bool { return !u.Off && !u.Machine })
		switch {
		case several:
			add(at, "Several connected devices are %s. Choose the one at the right port", x.Device)
		case !ok:
		case d.Held != "":
			add(at, "Nothing else can have this device. %s", d.Held)
		case contained && d.NotContained != "":
			add(at, "%s", d.NotContained)
		case contained && model.IsBluetooth(x) != (d.Kind == api.HostDeviceStatusKindBluetooth):
			add(at, "This device is %s", d.ID)
		}
	}
}
