package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestVirtualFunctions(t *testing.T) {
	type function = api.ContainerVirtualFunction
	c := func(more ...function) Config {
		return Config{
			Interfaces: []api.Interface{
				{Name: "sfp", Type: api.InterfaceTypeEthernet, VirtualFunctions: Ptr(2), Addresses: &[]string{"10.0.0.1/24"}}, {Name: "lan", Type: api.InterfaceTypeEthernet},
				{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}},
			},
			Containers: &[]api.Container{
				{Name: "a", Interface: "apps", Address: "192.168.50.10", VirtualFunctions: Ptr(append([]function{{Name: "fast", Interface: "sfp", Vlan: Ptr(10), Address: Ptr("10.0.0.5/24"), Gateway: Ptr("10.0.0.1")}}, more...))},
				{Name: "off", Interface: "apps", Address: "192.168.50.11", Disabled: Ptr(true), VirtualFunctions: &[]function{{Name: "fast", Interface: "sfp"}}},
			},
		}
	}
	problems := func(c Config) string {
		v := &checker{c: c}
		v.virtualFunctions()
		var out []string
		for _, p := range v.problems {
			out = append(out, strings.Join(p.Path, ".")+": "+p.Message)
		}
		return strings.Join(out, "\n")
	}
	if s := problems(c(function{Name: "second", Interface: "sfp"})); s != "" {
		t.Errorf("a good configuration: %s", s)
	}
	for want, more := range map[string][]function{
		"used twice":                {{Name: "fast", Interface: "sfp"}},
		"eth0 already":              {{Name: "eth0", Interface: "sfp"}},
		"up to 15 small":            {{Name: "../x", Interface: "sfp"}},
		"lan has no virtual":        {{Name: "b", Interface: "lan"}},
		"no physical port":          {{Name: "b", Interface: "apps"}},
		"There is no port":          {{Name: "b", Interface: "other"}},
		"others have them all":      {{Name: "b", Interface: "sfp"}, {Name: "c", Interface: "sfp"}},
		"between 1 and 4094":        {{Name: "b", Interface: "sfp", Vlan: Ptr(4095)}},
		"with prefix length":        {{Name: "b", Interface: "sfp", Address: Ptr("10.0.0.6")}},
		"sfp already has this":      {{Name: "b", Interface: "sfp", Address: Ptr("10.0.0.1/24")}},
		"only have one adapter":     {{Name: "b", Interface: "sfp", Address: Ptr("192.168.50.20/24")}},
		"another address in the":    {{Name: "b", Interface: "sfp", Gateway: Ptr("10.0.0.1")}},
		"fast leads to the other":   {{Name: "b", Interface: "sfp", Address: Ptr("10.1.0.6/24"), Gateway: Ptr("10.1.0.1")}},
		"\"router\" is not an addr": {{Name: "b", Interface: "sfp", Gateway: Ptr("router")}},
	} {
		if s := problems(c(more...)); !strings.Contains(s, want) {
			t.Errorf("want %q, got %q", want, s)
		}
	}
}
