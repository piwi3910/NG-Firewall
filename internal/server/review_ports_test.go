package server

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// A change of the network card's settings must not make a firewall behind
// another router look as if it were on the internet.
func TestSameAddresses(t *testing.T) {
	with := func(change func(*api.Interface)) model.Config {
		i := api.Interface{Name: "eth0", Type: api.InterfaceTypeEthernet, Mode: "dhcp"}
		change(&i)
		return model.Config{Interfaces: []api.Interface{i}}
	}
	now := with(func(*api.Interface) {})
	if !sameAddresses(now, with(func(i *api.Interface) {
		i.FlowControl, i.Xdp, i.Mtu = model.Ptr(api.InterfaceFlowControlOff), model.Ptr(api.InterfaceXdpOff), model.Ptr(9000)
	}), "eth0") {
		t.Error("settings of the card count as other addresses")
	}
	if sameAddresses(now, with(func(i *api.Interface) { i.Mode = "static" }), "eth0") || sameAddresses(now, model.Config{}, "eth0") {
		t.Error("other addresses count as the same")
	}
	if now.Interfaces[0].Mode != "dhcp" || !sameAddresses(now, now, "eth1") {
		t.Error("an interface that neither has")
	}
}
