package model_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func withMachine(change func(*model.Config, *api.VirtualMachine)) model.Config {
	c := withContainer(func(*model.Config, *api.Container) {})
	x := api.VirtualMachine{Name: "debian", Interface: "apps", Address: "192.168.50.11"}
	change(&c, &x)
	c.VirtualMachines = &[]api.VirtualMachine{x}
	return c
}

func TestMachines(t *testing.T) {
	for want, change := range map[string]func(*model.Config, *api.VirtualMachine){
		"": func(_ *model.Config, x *api.VirtualMachine) {
			x.Image, x.Installer = model.Ptr("https://example.com/a.qcow2"), model.Ptr("http://192.168.1.5/b.iso")
			x.InstallerSha256 = model.Ptr(strings.Repeat("0a", 32))
			x.Disks = &[]api.VirtualDisk{{Name: "data", SizeGb: 5}}
			x.Login, x.Password, x.SshKeys = model.Ptr("me"), model.Ptr("a b"), &[]string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGZvb2Jhcg== me@home"}
			x.Setup = model.Ptr("#!/bin/sh\ntrue\n")
		},
		"virtualMachines.unifi.name: There is already a container unifi":              func(_ *model.Config, x *api.VirtualMachine) { x.Name = "unifi" },
		"virtualMachines.debian.address: ":                                            func(_ *model.Config, x *api.VirtualMachine) { x.Address = "192.168.50.10" },
		"virtualMachines.debian.address: 192.168.50.1 is the address of the firewall": func(_ *model.Config, x *api.VirtualMachine) { x.Address = "192.168.50.1" },
		"virtualMachines.debian.interface: eth9 has no IPv4 network": func(c *model.Config, x *api.VirtualMachine) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "eth9", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeNone})
			x.Interface = "eth9"
		},
		"virtualMachines.debian.address: A router gives addresses to eth9": func(c *model.Config, x *api.VirtualMachine) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "eth9", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeDhcp})
			x.Interface, x.Address = "eth9", "auto"
		},
		"virtualMachines.debian.address: 192.168.9.5 is one more address of the firewall": func(c *model.Config, x *api.VirtualMachine) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: "eth9", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.9.1/24", "192.168.9.5/32"}})
			x.Interface, x.Address = "eth9", "192.168.9.5"
		},
		"virtualMachines.debian.cpus: Use a number":                               func(_ *model.Config, x *api.VirtualMachine) { x.Cpus = model.Ptr(0) },
		"virtualMachines.debian.memoryMb: Use a number":                           func(_ *model.Config, x *api.VirtualMachine) { x.MemoryMb = model.Ptr(100) },
		"virtualMachines.debian.image: \"file:///etc/shadow\" is not the address": func(_ *model.Config, x *api.VirtualMachine) { x.Image = model.Ptr("file:///etc/shadow") },
		"virtualMachines.debian.imageSha256: Give the SHA-256":                    func(_ *model.Config, x *api.VirtualMachine) { x.Image = model.Ptr("http://example.com/a.img") },
		"virtualMachines.debian.disks.../x: \"../x\" is used already or is not":   func(_ *model.Config, x *api.VirtualMachine) { x.Disks = &[]api.VirtualDisk{{Name: "../x", SizeGb: 1}} },
		"virtualMachines.debian.disks.disk: \"disk\" is used already": func(_ *model.Config, x *api.VirtualMachine) {
			x.Disks = &[]api.VirtualDisk{{Name: model.MainDisk, SizeGb: 1}}
		},
		"virtualMachines.debian.login: \"root\" cannot":      func(_ *model.Config, x *api.VirtualMachine) { x.Login = model.Ptr("root") },
		"virtualMachines.debian.login: Name the user":        func(_ *model.Config, x *api.VirtualMachine) { x.Password = model.Ptr("secret") },
		"virtualMachines.debian.password: A password cannot": func(_ *model.Config, x *api.VirtualMachine) { x.Login, x.Password = model.Ptr("me"), model.Ptr("a\nb") },
		"virtualMachines.debian.sshKeys: This is not": func(_ *model.Config, x *api.VirtualMachine) {
			x.Login, x.SshKeys = model.Ptr("me"), &[]string{"-----BEGIN OPENSSH PRIVATE KEY-----"}
		},
		"virtualMachines.debian.setup: Start with": func(_ *model.Config, x *api.VirtualMachine) { x.Setup = model.Ptr("echo") },
	} {
		if got := problems(withMachine(change)); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}

// The system in a machine sees another network card when its address changes.
func TestHardwareAddressStays(t *testing.T) {
	x := api.VirtualMachine{Name: "a", Uuid: model.Ptr("6f1e1a52-8d4b-4c0e-9a55-0d6b5f2b8a11")}
	before := model.MachineAddress(x)
	x.Name, x.Address = "b", "192.168.50.12"
	if now := model.MachineAddress(x); now != before || !strings.HasPrefix(now, "52:54:") || len(now) != 17 {
		t.Errorf("%s and then %s", before, now)
	}
	x.Uuid = model.Ptr("6f1e1a52-8d4b-4c0e-9a55-0d6b5f2b8a12")
	if model.MachineAddress(x) == before {
		t.Error("two machines have the same address")
	}
}
