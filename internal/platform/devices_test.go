package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/deviceplugin"
	"github.com/azrtydxb/Kuvryn-Guard/internal/hardware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const stickID = "usb:10c4:ea60:0001"

func deviceConfig() model.Config {
	return model.Config{
		Interfaces:  []api.Interface{{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}}},
		HostDevices: &[]api.HostDevice{{Name: "zigbee", Device: stickID}, {Name: "radio", Device: "bluetooth:0a12:0001"}, {Name: "key", Device: "usb:1050:0407"}},
		Containers: &[]api.Container{{Name: "home", Image: "x:1", Interface: "apps", Address: "192.168.50.10",
			HostDevices: &[]api.ContainerDevice{{Device: "zigbee", Path: model.Ptr("/dev/stick")}, {Device: "radio"}}}},
		VirtualMachines: &[]api.VirtualMachine{{Name: "vm", Interface: "apps", Address: "192.168.50.11", HostDevices: &[]string{"key"}}},
	}
}

// stick is a serial adapter that was plugged in for the number-th time.
func stick(id, port string, number int, tty uint32) hardware.HostDevice {
	d := hardware.HostDevice{ID: id, Model: id[4:13], Mark: strings.TrimPrefix(id[13:], ":"), Port: port, Stamp: port + " " + string(rune('0'+number)), Bus: 1, Number: number,
		Files: []hardware.DeviceFile{{Path: "/dev/bus/usb/001/00" + string(rune('0'+number)), Major: 189, Minor: uint32(number)}}}
	if tty != 0 {
		d.Files = append(d.Files, hardware.DeviceFile{Path: "/dev/ttyUSB0", Major: 188, Minor: tty - 1, Links: []string{"/dev/serial/by-id/usb-stick"}})
	}
	return d
}

func testDevices(t *testing.T, connected *[]hardware.HostDevice) *devices {
	d := newDevices()
	d.dir, d.file, d.plugins = filepath.Join(t.TempDir(), "dev"), filepath.Join(t.TempDir(), "plugged"), deviceplugin.New(t.TempDir())
	d.given = map[string]attached{}
	d.mount = func() error { return os.MkdirAll(d.dir, 0o700) }
	d.look = func(model.Config) []hardware.HostDevice { return *connected }
	d.mknod = func(p string, f hardware.DeviceFile, _ uint32) error { return os.WriteFile(p, []byte(f.Path), 0o600) }
	return d
}

func TestDevicesAfterPluggingIn(t *testing.T) {
	c, connected := deviceConfig(), []hardware.HostDevice{}
	d := testDevices(t, &connected)
	look := func() string {
		t.Helper()
		if err := d.find(c); err != nil {
			t.Fatal(err)
		}
		return d.stamp("zigbee")
	}
	x := (*c.Containers)[0]
	if look() != "" || model.Str(d.absent(x)) != "The devices zigbee, radio are not connected" {
		t.Errorf("without the stick: %q, %v", d.stamp("zigbee"), d.absent(x))
	}
	x.HostDevices = &[]api.ContainerDevice{{Device: "zigbee"}}
	// Its driver needs a moment, and nothing starts again before all files are there.
	connected = []hardware.HostDevice{stick(stickID, "1-2", 3, 0)}
	look()
	connected = []hardware.HostDevice{stick(stickID, "1-2", 3, 1)}
	if look() != "" {
		t.Error("it is given away before it is ready")
	}
	if look() != "1-2 3" || d.absent(x) != nil {
		t.Errorf("the stick is not there: %v", d.absent(x))
	}
	if b, err := os.ReadFile(filepath.Join(d.dir, "zigbee", "open", "1")); err != nil || string(b) != "/dev/ttyUSB0" {
		t.Errorf("no file for it: %s, %v", b, err)
	}
	// The app goes on when somebody pulls it out, or when its driver leaves.
	connected = []hardware.HostDevice{stick(stickID, "1-2", 3, 0)}
	if look() != "1-2 3" || len(d.given["zigbee"].Files) != 2 {
		t.Error("the app starts again when a driver leaves")
	}
	connected = nil
	if look() != "1-2 3" || d.absent(x) == nil {
		t.Error("the app starts again when the stick is pulled out, or nobody hears of it")
	}
	// Another port.
	connected = []hardware.HostDevice{stick(stickID, "1-4", 5, 1)}
	look()
	if look() != "1-4 5" || d.absent(x) != nil {
		t.Error("the app does not notice that the stick is back")
	}
	// The file of a device that is gone can belong to another one.
	connected = []hardware.HostDevice{stick("usb:1111:2222", "1-5", 6, 1)}
	if look() != "" {
		t.Error("the app keeps access to a device that is not its own")
	}
	if _, err := os.Stat(filepath.Join(d.dir, "zigbee")); err == nil {
		t.Error("the files of it are still there")
	}
	// What the firewall needs itself is for nobody else.
	held := stick(stickID, "1-4", 7, 1)
	held.Held = "It is the UPS of the firewall"
	connected = []hardware.HostDevice{held}
	look()
	if look() != "" {
		t.Error("an app got the UPS")
	}
}

func TestGpuForSeveral(t *testing.T) {
	gpu := &[]api.ContainerDevice{{Device: "gpu"}}
	c := model.Config{HostDevices: &[]api.HostDevice{{Name: "gpu", Device: "gpu:1002:13c0"}}, Containers: &[]api.Container{{Name: "a", HostDevices: gpu}, {Name: "b", HostDevices: gpu}}}
	x := hardware.HostDevice{Kind: api.HostDeviceStatusKindGpu, Model: "1002:13c0", Port: "0000:0a:00.0", Stamp: "0000:0a:00.0"}
	connected := []hardware.HostDevice{x}
	d := testDevices(t, &connected)
	look := func() {
		t.Helper()
		if err := d.find(c); err != nil {
			t.Fatal(err)
		}
	}
	look()
	look()
	if s := d.absent((*c.Containers)[0]); d.stamp("gpu") != "" || s == nil || !strings.Contains(*s, "driver") {
		t.Errorf("without its driver: %v", s)
	}
	x.Files = []hardware.DeviceFile{{Path: "/dev/dri/renderD128", Major: 226, Minor: 128}, {Path: hardware.KfdFile, Major: 510}}
	// A second one has the same file for computing.
	y := x
	y.Model, y.Stamp, y.Files = "1002:7550", "0000:0b:00.0", []hardware.DeviceFile{{Path: "/dev/dri/renderD129", Major: 226, Minor: 129}, x.Files[1]}
	connected = []hardware.HostDevice{x, y}
	look()
	look()
	if d.stamp("gpu") == "" || d.absent((*c.Containers)[1]) != nil {
		t.Error("it is not there with its driver")
	}
	look()
	if d.stamp("gpu") == "" {
		t.Error("the other one takes it away")
	}
	b, _ := json.Marshal(workloads(c, nil, nil, d.stamp))
	if n := strings.Count(string(b), `"limits":{"kvguard.local/gpu":"1"}`); n != 2 {
		t.Errorf("%d containers have it", n)
	}
	if strings.Contains(string(b), "/run/dbus") {
		t.Error("they have Bluetooth")
	}
}

func TestDevicesInContainers(t *testing.T) {
	c, connected := deviceConfig(), []hardware.HostDevice{stick(stickID, "1-2", 3, 1), {ID: "usb:1050:0407", Model: "1050:0407", Stamp: "2-1 4", Bus: 2, Number: 4,
		Files: []hardware.DeviceFile{{Path: "/dev/bus/usb/002/004", Major: 189, Minor: 131}}}}
	d := testDevices(t, &connected)
	hash := func() any {
		if err := d.find(c); err != nil {
			t.Fatal(err)
		}
		return workloads(c, nil, nil, d.stamp)[0]["spec"].(object)["template"].(object)["metadata"].(object)["annotations"].(object)[hashNote]
	}
	without := hash()
	if with := hash(); with == without || with != hash() {
		t.Error("the container is not replaced once when the stick comes")
	}
	b, _ := json.Marshal(workloads(c, nil, nil, d.stamp))
	if s := string(b); !strings.Contains(s, `"limits":{"kvguard.local/zigbee":"1"}`) || strings.Contains(s, `"privileged":true`) {
		t.Error(s)
	} else if !strings.Contains(s, `{"mountPath":"/run/dbus","name":"volume-0","readOnly":true}`) || !strings.Contains(s, `"value":"unix:path=/run/dbus/system_bus_socket"`) {
		t.Errorf("no Bluetooth: %s", s)
	}
	a := d.forContainer("zigbee", d.given["zigbee"], "/dev/stick")
	at := map[string]string{}
	for _, m := range a.Mounts {
		at[m.ContainerPath] = filepath.Base(m.HostPath)
	}
	if len(a.Devices) != 2 || a.Devices[0].Permissions != "rw" || !strings.HasSuffix(a.Devices[0].HostPath, "/zigbee/rule/0") || at["/dev/stick"] != "1" || at["/dev/ttyUSB0"] != "1" || at["/dev/serial/by-id/usb-stick"] != "1" || at["/dev/bus/usb/001/003"] != "0" {
		t.Errorf("%v, %v", a.Devices, at)
	}
	m, err := d.forMachine("key", d.given["key"])
	if err != nil || m.Envs["USB_RESOURCE_KVGUARD_LOCAL_KEY"] != "2:4" || m.Devices[0].ContainerPath != "/dev/bus/usb/002/004" {
		t.Errorf("%v, %v", m, err)
	}
	if b, _ := json.Marshal(permitted(c)); string(b) != `[{"externalResourceProvider":true,"resourceName":"kvguard.local/key","selectors":[{"product":"0407","vendor":"1050"}]}]` {
		t.Errorf("KubeVirt permits %s", b)
	}
	// A machine does not start again for a device, because that is like pulling its power.
	x := (*c.VirtualMachines)[0]
	l, note := d.ofMachine(x)
	with, _ := json.Marshal(machine(c, x, "/v", nil, nil, l, note))
	alone, _ := json.Marshal(machine(c, x, "/v", nil, nil, nil, ""))
	if !strings.Contains(string(with), `"hostDevices":[{"deviceName":"kvguard.local/key","name":"key"}]`) || strings.Contains(string(alone), "hostDevices") {
		t.Errorf("%s", with)
	}
	mark := func(b []byte) string { _, s, _ := strings.Cut(string(b), hashNote+`":"`); return s[:16] }
	if mark(with) != mark(alone) {
		t.Error("a machine starts again when a device comes")
	}
}
