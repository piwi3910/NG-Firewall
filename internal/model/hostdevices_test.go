package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestHostDevices(t *testing.T) {
	use := func(names ...string) *[]api.ContainerDevice {
		var l []api.ContainerDevice
		for _, n := range names {
			n, p, own := strings.Cut(n, " ")
			d := api.ContainerDevice{Device: n}
			if own {
				d.Path = &p
			}
			l = append(l, d)
		}
		return &l
	}
	c := func() Config {
		return Config{
			HostDevices: &[]api.HostDevice{{Name: "stick", Device: "usb:10c4:ea60:0001"}, {Name: "radio", Device: "bluetooth:0a12:0001@1-2"}, {Name: "gpu", Device: "gpu:1002:13c0@0000:0a:00.0"}},
			Containers:  &[]api.Container{{Name: "a", HostDevices: use("stick", "radio", "gpu")}, {Name: "b", HostDevices: use("radio", "gpu")}},
		}
	}
	problems := func(c Config) string {
		v := &checker{c: c}
		v.hostDevices()
		var out []string
		for _, p := range v.problems {
			out = append(out, strings.Join(p.Path, ".")+": "+p.Message)
		}
		return strings.Join(out, "\n")
	}
	if s := problems(c()); s != "" {
		t.Errorf("a good configuration: %s", s)
	}
	if x := c(); !UsesBluetooth(x) || !UsesGpu(x) || len(UsedDevices(x)) != 3 {
		t.Error("it does not see what is used")
	}
	for name, x := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"not a device":  {func(c *Config) { (*c.HostDevices)[0].Device = "/dev/sda" }, "is not a device"},
		"twice":         {func(c *Config) { (*c.HostDevices)[0].Device = (*c.HostDevices)[1].Device }, "this device already"},
		"unknown":       {func(c *Config) { (*c.Containers)[1].HostDevices = use("other") }, "containers.b.hostDevices.other: There is no"},
		"two have it":   {func(c *Config) { (*c.Containers)[1].HostDevices = use("stick") }, "only one"},
		"a bad path":    {func(c *Config) { (*c.Containers)[0].HostDevices = use("stick /dev/../etc") }, "not a path"},
		"path of radio": {func(c *Config) { (*c.Containers)[0].HostDevices = use("radio /dev/x") }, "no path"},
		"path of a GPU": {func(c *Config) { (*c.Containers)[0].HostDevices = use("gpu /dev/x") }, "no other path"},
		"GPU on USB":    {func(c *Config) { (*c.HostDevices)[2].Device = "gpu:1002:13c0@1-2" }, "is not a device"},
		"GPU of a machine": {func(c *Config) {
			c.VirtualMachines = &[]api.VirtualMachine{{Name: "vm", HostDevices: &[]string{"gpu"}}}
		}, "Only containers"},
		"a machine too": {func(c *Config) {
			c.VirtualMachines = &[]api.VirtualMachine{{Name: "vm", HostDevices: &[]string{"radio"}}}
		}, "for itself"},
	} {
		y := c()
		x.change(&y)
		if s := problems(y); !strings.Contains(s, x.want) {
			t.Errorf("%s: %q", name, s)
		}
	}
	// Whoever is off leaves the device to another one.
	y := c()
	(*y.Containers)[1].HostDevices, (*y.Containers)[1].Disabled = use("stick"), Ptr(true)
	if s := problems(y); s != "" {
		t.Error(s)
	}
}
