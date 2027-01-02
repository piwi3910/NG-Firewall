package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// An action can only ask for what the API of the maker offers.
func TestDeviceActions(t *testing.T) {
	c := namedConfig()
	c.Controllers = &[]api.Controller{
		{Name: "router", Type: api.ControllerTypeOpenwrt, Address: "192.0.2.5", Username: Ptr("root"), Password: Ptr("secret")},
		{Name: "leaf", Type: api.ControllerTypeSonic, Address: "192.0.2.6", Username: Ptr("admin"), Password: Ptr("secret")},
		{Name: "central", Type: api.ControllerTypeAruba, Address: "api.example.com", ClientId: Ptr("id"), Key: Ptr("secret")},
	}
	const off, reboot = api.ActionTypeDeviceInterfaceOff, api.ActionTypeDeviceReboot
	for _, x := range []struct {
		kind             api.ActionType
		controller, what string
		wrong            string
	}{
		{off, "router", "wwan", ""}, {reboot, "router", "", ""}, {off, "leaf", "Eth1/2", ""}, {reboot, "central", "ap", ""},
		{off, "router", "", "deviceInterface"}, {off, "router", strings.Repeat("a", 201), "deviceInterface"}, {off, "none", "wwan", "controller"}, {reboot, "leaf", "", "controller"}, {off, "central", "1", "controller"},
	} {
		c.Actions = &[]api.Action{{Name: "act", Type: x.kind, Controller: &x.controller, DeviceInterface: &x.what}}
		var found []string
		for _, p := range Validate(c) {
			if at := strings.Join(p.Path, "."); strings.Contains(at, "actions") {
				found = append(found, at)
			}
		}
		if x.wrong == "" && len(found) > 0 || x.wrong != "" && (len(found) != 1 || !strings.HasSuffix(found[0], x.wrong)) {
			t.Errorf("%+v: %q", x, found)
		}
	}
}
