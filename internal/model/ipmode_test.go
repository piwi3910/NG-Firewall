package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func TestIPv6ModeOfOldConfigurations(t *testing.T) {
	for _, x := range []struct {
		i    api.Interface
		want api.InterfaceIpv6Mode
	}{
		{api.Interface{Type: "ethernet", Mode: "dhcp"}, "auto"},
		{api.Interface{Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}, RequestPrefix: Ptr(56)}, "auto"},
		{api.Interface{Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}, PrefixFrom: Ptr("wan")}, "prefix"},
		{api.Interface{Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24", "2001:db8::1/64"}}, "static"},
		{api.Interface{Type: "ethernet", Mode: "static", Addresses: &[]string{"192.0.2.1/24"}}, "link-local"},
		{api.Interface{Type: "ethernet", Mode: "none"}, "off"},
		{api.Interface{Type: "pppoe", Mode: "none"}, "link-local"},
		{api.Interface{Type: "pppoe", Mode: "none", RequestPrefix: Ptr(56)}, "auto"},
		{api.Interface{Type: "ethernet", Mode: "dhcp", Ipv6Mode: Ptr(api.InterfaceIpv6ModeOff)}, "off"},
	} {
		if got := IPv6Mode(x.i); got != x.want {
			t.Errorf("%+v: %s, not %s", x.i, got, x.want)
		}
	}
}

func TestAddressing(t *testing.T) {
	four, six := "192.0.2.1/24", "2001:db8:5::1/64"
	for name, x := range map[string]struct {
		i    api.Interface
		want string // a part of the only problem, or nothing
	}{
		"fixed and announced":      {api.Interface{Mode: "static", Addresses: &[]string{four}, Ipv6Mode: Ptr(api.InterfaceIpv6ModeSlaac)}, ""},
		"DHCP and fixed":           {api.Interface{Mode: "dhcp", Addresses: &[]string{six}, Ipv6Mode: Ptr(api.InterfaceIpv6ModeStatic)}, ""},
		"only IPv6":                {api.Interface{Mode: "none", Addresses: &[]string{six}, Ipv6Mode: Ptr(api.InterfaceIpv6ModeStatic)}, ""},
		"both fixed, one missing":  {api.Interface{Mode: "static", Addresses: &[]string{six}, Ipv6Mode: Ptr(api.InterfaceIpv6ModeStatic)}, "Add an IPv4 address"},
		"fixed without an address": {api.Interface{Mode: "dhcp", Ipv6Mode: Ptr(api.InterfaceIpv6ModeStatic)}, "Add an IPv6 address"},
		"off with an address":      {api.Interface{Mode: "dhcp", Addresses: &[]string{six}, Ipv6Mode: Ptr(api.InterfaceIpv6ModeOff)}, "IPv6 addresses need"},
		"DHCP with an address":     {api.Interface{Mode: "dhcp", Addresses: &[]string{four}, Ipv6Mode: Ptr(api.InterfaceIpv6ModeAuto)}, "IPv4 addresses need"},
		"DHCP and one more":        {api.Interface{Mode: "dhcp", Addresses: &[]string{"192.0.2.9/32"}}, ""},
		"DHCP and more of both":    {api.Interface{Mode: "dhcp", Addresses: &[]string{"192.0.2.9/32", six}, Ipv6Mode: Ptr(api.InterfaceIpv6ModeStatic)}, ""},
		"none and one more":        {api.Interface{Mode: "none", Addresses: &[]string{"192.0.2.9/32"}}, "IPv4 addresses need"},
		"a part of no prefix":      {api.Interface{Mode: "none", Ipv6Mode: Ptr(api.InterfaceIpv6ModePrefix)}, "Choose the interface"},
		"a prefix without asking":  {api.Interface{Mode: "dhcp", RequestPrefix: Ptr(56), Ipv6Mode: Ptr(api.InterfaceIpv6ModeOff)}, "Asking for a prefix"},
		"nonsense":                 {api.Interface{Mode: "dhcp", Ipv6Mode: Ptr(api.InterfaceIpv6Mode("maybe"))}, "is not a way"},
		"a modem":                  {api.Interface{Type: "mobile", Mode: "none", Ipv6Mode: Ptr(api.InterfaceIpv6ModeSlaac)}, "decides about IPv6 itself"},
	} {
		x.i.Name = "x0"
		if x.i.Type == "" {
			x.i.Type = api.InterfaceTypeEthernet
		}
		var got []string
		for _, p := range Validate(Config{System: api.System{Hostname: "fw"}, Interfaces: []api.Interface{x.i}}) {
			if p.Path[0] == "interfaces" {
				got = append(got, p.Message)
			}
		}
		if x.want == "" && len(got) > 0 || x.want != "" && (len(got) != 1 || !strings.Contains(got[0], x.want)) {
			t.Errorf("%s: %q", name, got)
		}
	}
	c := Config{System: api.System{Hostname: "fw"}, Interfaces: []api.Interface{
		{Name: "a", Type: "ethernet", Mode: "none", Ipv6Mode: Ptr(api.InterfaceIpv6ModeSlaac)},
		{Name: "br", Type: "bridge", Mode: "dhcp", Members: &[]string{"a"}}}}
	if p := Validate(c); len(p) == 0 || !strings.Contains(p[0].Message, "Turn IPv6 of a off") {
		t.Errorf("a member with IPv6: %+v", p)
	}
}
