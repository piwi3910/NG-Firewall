package render_test

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestPlaceOfMachine(t *testing.T) {
	for pod, want := range map[string]string{"web-0": "web-0", "virt-launcher-my-vm-x7k2p": "virt-launcher-my-vm", "virt-launcher-": "virt-launcher-", "virt-launcher-x": "virt-launcher-x"} {
		if got := render.PlaceName(pod); got != want {
			t.Errorf("%s is %s", pod, got)
		}
	}
	c := model.Config{
		Interfaces:      []api.Interface{{Name: "vms", Type: api.InterfaceTypeBridge, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.50.1/24"}}},
		VirtualMachines: &[]api.VirtualMachine{{Name: "my-vm", Interface: "vms", Address: "192.168.50.10"}, {Name: "off", Interface: "vms", Address: "192.168.50.11", Disabled: model.Ptr(true)}},
	}
	all := render.Attachments(c)
	if a := all[render.PlaceName("virt-launcher-my-vm-x7k2p")]; a.Bridge != "vms" || a.Address != "192.168.50.10/24" || a.Gateway != "192.168.50.1" {
		t.Errorf("%+v", all)
	}
	if !render.NeedsPlatform(c) {
		t.Error("Kubernetes stays off")
	}
	// A server on the same bridge leaves the machine to KubeVirt, which answers it.
	c.Dhcp = []api.DhcpServer{{Interface: "vms", Start: "192.168.50.100", End: "192.168.50.200"}}
	said := false
	for _, f := range render.Platform(c).Files {
		said = said || strings.Contains(f.Content, "192.168.50.10/24")
	}
	if !said {
		t.Error("the network plugin does not learn the place")
	}
	(*c.VirtualMachines)[0].Disabled = model.Ptr(true)
	if render.NeedsPlatform(c) {
		t.Error("Kubernetes runs for a machine that is off")
	}
}
