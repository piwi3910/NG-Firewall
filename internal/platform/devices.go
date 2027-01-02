package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/deviceplugin"
	"github.com/azrtydxb/Kuvryn-Guard/internal/hardware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// devicesDir has the files of the devices that somebody has. devicesMount puts a
	// file system there in which they work and that containers can have parts of.
	devicesDir   = "/dev/kvguard"
	devicesMount = "dev-kvguard.mount"
	// pluggedFile remembers them while kvguardd restarts. After a start of the
	// firewall itself all are new anyway.
	pluggedFile = "/run/kvguard-devices.json"
	// devicesNote says on a virtual machine what was plugged in when it started.
	devicesNote = "kvguard.local/devices"
)

// sharers is how many containers can have a device that they share. Kubernetes wants a number.
const sharers = 64

// attached is a device since it was plugged in. Its files stay those of the first look at
// which nothing changed any more, so that a driver that comes or goes later does not
// restart what uses it.
type attached struct {
	Stamp       string
	Files       []hardware.DeviceFile
	Bus, Number int
}

// devices gives devices of the firewall to containers and virtual machines.
type devices struct {
	dir, file string
	look      func(model.Config) []hardware.HostDevice
	plugins   *deviceplugin.Plugins
	mount     func() error
	mknod     func(path string, f hardware.DeviceFile, mode uint32) error
	given     map[string]attached // by the name in the configuration
	before    map[string]attached // what the last look saw, until it is the same twice
	here      map[string]bool     // what is connected now
	idle      map[string]bool     // what is there without its driver
	failed    string
}

func newDevices() *devices {
	d := &devices{dir: devicesDir, file: pluggedFile, plugins: deviceplugin.New(""), mount: mountDevices, mknod: mknod, given: map[string]attached{}, before: map[string]attached{}, here: map[string]bool{}}
	if b, err := os.ReadFile(d.file); err == nil {
		_ = json.Unmarshal(b, &d.given)
	}
	return d
}

// mountDevices asks systemd, because what this service mounts itself nobody else sees.
func mountDevices() error {
	var here, above unix.Stat_t
	if unix.Stat(devicesDir, &here) == nil && unix.Stat(filepath.Dir(devicesDir), &above) == nil && here.Dev != above.Dev {
		return nil
	}
	_, err := output(exec.Command("systemctl", "start", devicesMount))
	return err
}

func mknod(path string, f hardware.DeviceFile, mode uint32) error {
	if err := unix.Mknod(path, unix.S_IFCHR|mode, int(unix.Mkdev(f.Major, f.Minor))); err != nil {
		return &fs.PathError{Op: "mknod", Path: path, Err: err}
	}
	return os.Chmod(path, os.FileMode(mode))
}

// taken lists the devices of c that whole programs or machines get. Containers reach
// Bluetooth in another way.
func taken(c model.Config) []api.HostDevice {
	users := model.DeviceUsers(c)
	return slices.DeleteFunc(model.UsedDevices(c), func(d api.HostDevice) bool {
		return model.IsBluetooth(d) && !slices.ContainsFunc(users[d.Name], func(u model.DeviceUser) bool { return u.Machine && !u.Off })
	})
}

// keep looks at what is plugged in and offers it to Kubernetes.
func (d *devices) keep(ctx context.Context, c model.Config) {
	err := errors.Join(d.find(c), d.offer(ctx, c))
	if err == nil {
		d.failed = ""
	} else if err.Error() != d.failed {
		d.failed = err.Error()
		slog.Warn("cannot offer devices to containers and virtual machines", "error", err)
	}
}

func (d *devices) find(c model.Config) error {
	want := taken(c)
	var all []hardware.HostDevice
	used := model.UsedDevices(c)
	if len(used) > 0 && d.look != nil {
		all = d.look(c)
	}
	given, seen := map[string]attached{}, map[string]attached{}
	d.here, d.idle = map[string]bool{}, map[string]bool{}
	for _, x := range used { // also those that BlueZ shares
		h, ok, _ := hardware.FindDevice(all, x.Device)
		d.here[x.Name] = ok && h.Held == ""
	}
	for _, x := range want {
		h, ok, _ := hardware.FindDevice(all, x.Device)
		d.idle[x.Name] = ok && model.IsGpu(x) && len(h.Files) == 0
		ok = ok && h.Held == "" && !d.idle[x.Name]
		old, had := d.given[x.Name]
		// Linux gives the numbers of files to others when a device is gone. Whoever had
		// them would reach a device that is not theirs.
		if had && reused(old, all) {
			had = false
		}
		now := attached{h.Stamp, h.Files, h.Bus, h.Number}
		switch {
		case had && (!ok || old.Stamp == now.Stamp):
			given[x.Name] = old
		case ok && reflect.DeepEqual(d.before[x.Name], now):
			given[x.Name] = now
		case ok:
			seen[x.Name] = now
			if had {
				given[x.Name] = old
			}
		}
		d.here[x.Name] = ok && given[x.Name].Stamp == now.Stamp
	}
	d.before = seen
	if reflect.DeepEqual(given, d.given) {
		return nil
	}
	var errs []error
	for name := range d.given {
		if !reflect.DeepEqual(given[name], d.given[name]) {
			errs = append(errs, os.RemoveAll(filepath.Join(d.dir, name)))
		}
	}
	for name, p := range given {
		if !reflect.DeepEqual(p, d.given[name]) {
			if err := d.makeNodes(name, p); err != nil {
				errs = append(errs, err)
				delete(given, name) // the next look tries it again
			}
		}
	}
	d.given = given
	b, err := json.Marshal(given)
	if err == nil {
		err = os.WriteFile(d.file, b, 0o600)
	}
	return errors.Join(append(errs, err)...)
}

// reused reports whether a file of p belongs to another device of all now.
func reused(p attached, all []hardware.HostDevice) bool {
	return slices.ContainsFunc(all, func(o hardware.HostDevice) bool {
		return o.Stamp != p.Stamp && slices.ContainsFunc(o.Files, func(f hardware.DeviceFile) bool {
			return f.Path != hardware.KfdFile && slices.ContainsFunc(p.Files, func(g hardware.DeviceFile) bool { return g.Major == f.Major && g.Minor == f.Minor })
		})
	})
}

// node is a file that opens the device. The user in a container is another one on the
// firewall, so everybody may open it, but only root can enter its directory.
func (d *devices) node(name string, i int) string {
	return filepath.Join(d.dir, name, "open", fmt.Sprint(i))
}

// rule is a file that nobody can open. It only tells Kubernetes the number of the device
// that a container may use. The container itself has to find it, as a user without rights.
func (d *devices) rule(name string, i int) string {
	return filepath.Join(d.dir, name, "rule", fmt.Sprint(i))
}

func (d *devices) makeNodes(name string, p attached) error {
	if err := d.mount(); err != nil {
		return err
	}
	dir := filepath.Join(d.dir, name)
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	for _, x := range []struct {
		dir  string
		mode os.FileMode
	}{{dir, 0o711}, {filepath.Join(dir, "open"), 0o700}, {filepath.Join(dir, "rule"), 0o711}} {
		// Mkdir alone leaves out what the umask of this service says.
		if err := errors.Join(os.Mkdir(x.dir, x.mode), os.Chmod(x.dir, x.mode)); err != nil {
			return err
		}
	}
	for i, f := range p.Files {
		if err := errors.Join(d.mknod(d.node(name, i), f, 0o666), d.mknod(d.rule(name, i), f, 0)); err != nil {
			return err
		}
	}
	return nil
}

func (d *devices) offer(ctx context.Context, c model.Config) error {
	want, users := map[string]deviceplugin.Device{}, model.DeviceUsers(c)
	for _, x := range taken(c) {
		i := slices.IndexFunc(users[x.Name], func(u model.DeviceUser) bool { return !u.Off })
		p, u := d.given[x.Name], users[x.Name][i]
		copies := 1
		if model.Shareable(x) && !u.Machine {
			copies = sharers
		}
		want[x.Name] = deviceplugin.Device{Copies: copies, Give: func() (*deviceplugin.Answer, error) {
			if u.Machine {
				return d.forMachine(x.Name, p)
			}
			return d.forContainer(x.Name, p, u.Path), nil
		}}
	}
	return d.plugins.Keep(ctx, want)
}

// forContainer gives all files of a device. Without the device it gives none, and the
// program starts without it.
func (d *devices) forContainer(name string, p attached, own string) *deviceplugin.Answer {
	out := &deviceplugin.Answer{}
	for i, f := range p.Files {
		at := d.node(name, i)
		// This allows the program to use the device. In the user namespace of a container
		// such a file appears where it is on the firewall, and belongs to nobody. So
		// mounts put one that works where programs look.
		rule := d.rule(name, i)
		out.Devices = append(out.Devices, &deviceplugin.File{HostPath: rule, ContainerPath: rule, Permissions: "rw"})
		for _, to := range append([]string{f.Path}, f.Links...) {
			if to != own {
				out.Mounts = append(out.Mounts, &deviceplugin.Mount{HostPath: at, ContainerPath: to})
			}
		}
	}
	if i := mainFile(p.Files); own != "" && i >= 0 {
		out.Mounts = append(out.Mounts, &deviceplugin.Mount{HostPath: d.node(name, i), ContainerPath: own})
	}
	return out
}

// mainFile is the one that somebody means who wants a device at a certain path.
func mainFile(l []hardware.DeviceFile) int {
	for _, prefix := range []string{"/dev/tty", "/dev/video", "/dev/usb/lp", "/dev/hidraw", "/dev/"} {
		if i := slices.IndexFunc(l, func(f hardware.DeviceFile) bool {
			return strings.HasPrefix(f.Path, prefix) && !strings.HasPrefix(f.Path, "/dev/bus/")
		}); i >= 0 {
			return i
		}
	}
	return len(l) - 1
}

// forMachine gives the whole device in the way that KubeVirt expects.
func (d *devices) forMachine(name string, p attached) (*deviceplugin.Answer, error) {
	i := slices.IndexFunc(p.Files, func(f hardware.DeviceFile) bool { return strings.HasPrefix(f.Path, "/dev/bus/usb/") })
	if i < 0 {
		return nil, fmt.Errorf("%s is not connected", name)
	}
	variable := "USB_RESOURCE_" + strings.NewReplacer("/", "_", ".", "_").Replace(strings.ToUpper(deviceplugin.Domain+name))
	return &deviceplugin.Answer{
		Envs:    map[string]string{variable: fmt.Sprintf("%d:%d", p.Bus, p.Number)},
		Devices: []*deviceplugin.File{{HostPath: d.node(name, i), ContainerPath: p.Files[i].Path, Permissions: "mrw"}},
	}, nil
}

// stamp changes when a device is plugged in again, and what has it has to start again.
func (d *devices) stamp(name string) string { return d.given[name].Stamp }

// missing lists those of names that are not connected.
func (d *devices) missing(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return d.here[n] })
}

// absent says which devices of a container are missing, or nothing.
func (d *devices) absent(x api.Container) *string {
	var names []string
	for _, p := range append(model.Companions(x), model.MainProgram(x)) {
		for _, y := range model.List(p.HostDevices) {
			names = append(names, y.Device)
		}
	}
	for _, n := range names {
		if d.idle[n] {
			return model.Ptr("The driver of " + n + " is not running. Device passthrough says why")
		}
	}
	return notConnected(d.missing(names))
}

func notConnected(names []string) *string {
	switch len(names) {
	case 0:
		return nil
	case 1:
		return model.Ptr("The device " + names[0] + " is not connected")
	default:
		return model.Ptr("The devices " + strings.Join(names, ", ") + " are not connected")
	}
}

// ofMachine describes the devices of x for KubeVirt: those that are connected, and a note
// that tells when one was plugged in since the machine started.
func (d *devices) ofMachine(x api.VirtualMachine) (l []object, note string) {
	for _, n := range model.List(x.HostDevices) {
		if d.here[n] {
			l = append(l, object{"name": n, "deviceName": deviceplugin.Domain + n})
			note += n + "=" + d.stamp(n) + ";"
		}
	}
	return l, note
}

// permitted lists what KubeVirt lets virtual machines have.
func permitted(c model.Config) []object {
	out, users := []object{}, model.DeviceUsers(c)
	for _, x := range taken(c) {
		if slices.ContainsFunc(users[x.Name], func(u model.DeviceUser) bool { return u.Machine && !u.Off }) {
			id := strings.SplitN(x.Device, ":", 4)
			product, _, _ := strings.Cut(id[2], "@")
			out = append(out, object{"resourceName": deviceplugin.Domain + x.Name, "externalResourceProvider": true, "selectors": []object{{"vendor": id[1], "product": product}}})
		}
	}
	return out
}
