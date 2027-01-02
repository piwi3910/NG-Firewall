package model_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func withContainer(change func(*model.Config, *api.Container)) model.Config {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	c.Interfaces = append(c.Interfaces, api.Interface{Name: "apps", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.50.1/24"}, Members: &[]string{}})
	x := api.Container{Name: "unifi", Image: "docker.io/library/nginx:1.29", Interface: "apps", Address: "192.168.50.10"}
	change(&c, &x)
	c.Containers = &[]api.Container{x}
	return c
}

func problems(c model.Config) string {
	var s []string
	for _, p := range model.Validate(c) {
		s = append(s, strings.Join(p.Path, ".")+": "+p.Message)
	}
	return strings.Join(s, "\n")
}

func TestContainers(t *testing.T) {
	for want, change := range map[string]func(*model.Config, *api.Container){
		"": func(_ *model.Config, x *api.Container) {
			x.Volumes = &[]string{"/data", "/var/lib/unifi"}
			x.Environment = &[]api.ContainerSetting{{Name: "TZ", Value: "Asia/Dubai"}}
		},
		"containers.unifi.address: 192.168.50.1 is the address of the firewall":      func(_ *model.Config, x *api.Container) { x.Address = "192.168.50.1" },
		"containers.unifi.address: 192.168.50.255 is the network":                    func(_ *model.Config, x *api.Container) { x.Address = "192.168.50.255" },
		"containers.unifi.address: 192.168.51.2 is not in the network of apps":       func(_ *model.Config, x *api.Container) { x.Address = "192.168.51.2" },
		"containers.unifi.hostPart: apps has no IPv6 network":                        func(_ *model.Config, x *api.Container) { x.HostPart = model.Ptr("::10") },
		"containers.unifi.hostPart: \"10\" is not the end":                           func(_ *model.Config, x *api.Container) { x.HostPart = model.Ptr("10") },
		"containers.unifi.interface: eth0 is not a bridge":                           func(_ *model.Config, x *api.Container) { x.Interface = "eth0" },
		"containers.unifi.volumes: \"/data/../etc\" cannot be a volume":              func(_ *model.Config, x *api.Container) { x.Volumes = &[]string{"/data/../etc"} },
		"containers.unifi.volumes: \"/proc/x\" cannot be a volume":                   func(_ *model.Config, x *api.Container) { x.Volumes = &[]string{"/proc/x"} },
		"containers.unifi.image: \"nginx --privileged\" is not the name of an image": func(_ *model.Config, x *api.Container) { x.Image = "nginx --privileged" },
		"interfaces.ctr-x: \"ctr-x\" is reserved":                                    func(c *model.Config, _ *api.Container) { c.Interfaces[1].Name = "ctr-x" },
		"containers.unifi.companions.unifi.name: A companion cannot be called unifi": func(_ *model.Config, x *api.Container) {
			x.Companions = &[]api.ContainerCompanion{{Name: "unifi", Image: "mongo:8"}}
		},
		"containers.unifi.companions.wait.name: A companion cannot be called wait": func(_ *model.Config, x *api.Container) {
			x.Companions = &[]api.ContainerCompanion{{Name: "wait", Image: "mongo:8"}}
		},
		"containers.unifi.companions.db.name: \"db\" is used twice": func(_ *model.Config, x *api.Container) {
			x.Companions = &[]api.ContainerCompanion{{Name: "db", Image: "mongo:8"}, {Name: "db", Image: "mongo:8"}}
		},
		"containers.unifi.companions.db.volumes: \"/proc/x\" cannot be a volume": func(_ *model.Config, x *api.Container) {
			x.Companions = &[]api.ContainerCompanion{{Name: "db", Image: "mongo:8", Volumes: &[]string{"/proc/x"}}}
		},
		"The DHCP server hands out 192.168.50.10": func(c *model.Config, _ *api.Container) {
			c.Dhcp = append(c.Dhcp, api.DhcpServer{Interface: "apps", Start: "192.168.50.5", End: "192.168.50.20"})
		},
	} {
		if got := problems(withContainer(change)); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}

func TestInspectionNeedsItsSwitch(t *testing.T) {
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	mode := api.IpsModeBlock
	c.Policies[0].Ips = &mode
	if got := problems(c); got != "" {
		t.Errorf("problems: %s", got)
	}
	if m := model.IpsModes(c); len(m) != 0 {
		t.Errorf("engines run while inspection is off: %v", m)
	}
	c.Ips = &api.Ips{Enabled: model.Ptr(true)}
	if m := model.IpsModes(c); len(m) != 1 || m[0] != mode {
		t.Errorf("engines: %v", m)
	}
	c.Policies[0].Action = api.PolicyActionDeny
	if got := problems(c); !strings.Contains(got, "Only traffic that is allowed") {
		t.Errorf("problems: %q", got)
	}
}
