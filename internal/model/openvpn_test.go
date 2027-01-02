package model

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func openvpnConfig() Config {
	c := Config{
		System: api.System{Hostname: "fw"},
		Users:  []api.User{{Name: "admin", Role: Ptr(api.RoleAdmin)}, {Name: "anna"}},
		Zones:  []api.Zone{{Name: "in", Interfaces: []string{"lan0", "ovpn"}, Access: &[]api.ZoneAccess{api.ZoneAccessHttps}}},
		Interfaces: []api.Interface{
			{Name: "lan0", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.1.1/24"}},
			{Name: "ovpn", Type: api.InterfaceTypeOpenvpn, Mode: api.InterfaceModeStatic, Addresses: &[]string{"10.10.0.1/24", "fd00:10::1/64"},
				Openvpn: &api.OpenvpnSettings{PublicAddress: Ptr("vpn.example.com"), Clients: &[]api.OpenvpnClient{
					{Name: "laptop", User: Ptr("anna"), Certificate: Ptr("laptop-00"), Addresses: &[]string{"10.10.0.2", "fd00:10::2"}},
					{Name: "branch", Certificate: Ptr("branch-01"), Addresses: &[]string{"10.10.0.3"}, Networks: &[]string{"10.20.0.0/16"}},
				}}},
		},
	}
	Normalize(&c)
	MakeSecrets(&c)
	return c
}

func TestOpenvpnServerChecks(t *testing.T) {
	if ps := Validate(openvpnConfig()); len(ps) > 0 {
		t.Fatalf("a good server: %+v", ps)
	}
	for want, change := range map[string]func(s *api.OpenvpnSettings, i *api.Interface){
		"one IPv4 address, such":          func(_ *api.OpenvpnSettings, i *api.Interface) { i.Addresses = &[]string{"fd00:10::1/64"} },
		"from /16 to /29":                 func(_ *api.OpenvpnSettings, i *api.Interface) { i.Addresses = &[]string{"10.10.0.1/32"} },
		"is the address of this firewall": func(s *api.OpenvpnSettings, _ *api.Interface) { (*s.Clients)[0].Addresses = &[]string{"10.10.0.1"} },
		"already belongs to laptop":       func(s *api.OpenvpnSettings, _ *api.Interface) { (*s.Clients)[1].Addresses = &[]string{"10.10.0.2"} },
		"is not in the network":           func(s *api.OpenvpnSettings, _ *api.Interface) { (*s.Clients)[1].Addresses = &[]string{"10.11.0.2"} },
		"cannot be used by a device":      func(s *api.OpenvpnSettings, _ *api.Interface) { (*s.Clients)[1].Addresses = &[]string{"10.10.0.255"} },
		"has the same certificate":        func(s *api.OpenvpnSettings, _ *api.Interface) { (*s.Clients)[1].Certificate = Ptr("laptop-00") },
		"has no file yet":                 func(s *api.OpenvpnSettings, _ *api.Interface) { (*s.Clients)[1].Certificate = Ptr("a\" b") },
		"cannot have all networks":        func(s *api.OpenvpnSettings, _ *api.Interface) { (*s.Clients)[1].Networks = &[]string{"0.0.0.0/0"} },
		"no use with the role server":     func(s *api.OpenvpnSettings, _ *api.Interface) { s.Username = Ptr("x") },
		"not a shared key":                func(s *api.OpenvpnSettings, _ *api.Interface) { s.SharedKey = Ptr("up /bin/sh\n") },
		"Line breaks and other control":   func(s *api.OpenvpnSettings, _ *api.Interface) { s.PublicAddress = Ptr("vpn.example.com\nup /bin/sh") },
		"already used by the web interfac": func(s *api.OpenvpnSettings, _ *api.Interface) {
			s.Port, s.Protocol = Ptr(4443), Ptr(api.OpenvpnSettingsProtocolTcp)
		},
	} {
		c := openvpnConfig()
		change(c.Interfaces[1].Openvpn, &c.Interfaces[1])
		var all []string
		for _, p := range Validate(c) {
			all = append(all, p.Message)
		}
		if !strings.Contains(strings.Join(all, "\n"), want) {
			t.Errorf("%q is not in %q", want, all)
		}
	}
	// Port 443 gets through most other firewalls, and is free as long as nothing is published.
	c := openvpnConfig()
	s := c.Interfaces[1].Openvpn
	s.Port, s.Protocol = Ptr(443), Ptr(api.OpenvpnSettingsProtocolTcp)
	if ps := Validate(c); len(ps) > 0 {
		t.Errorf("port 443: %+v", ps)
	}
	c.DestinationNat = []api.DestinationNat{{Name: "fwd", From: c.Zones[0].Name, Protocol: "tcp", Port: "443", Target: "192.168.1.9"}}
	if ps := Validate(c); len(ps) != 1 || !strings.Contains(ps[0].Message, "already used by the policy fwd") {
		t.Errorf("port 443 with a port forward: %+v", ps)
	}
}

func TestOpenvpnSecretsStay(t *testing.T) {
	c := openvpnConfig()
	key := Str(c.Interfaces[1].Openvpn.SharedKey)
	if MakeSecrets(&c); key == "" || key != Str(c.Interfaces[1].Openvpn.SharedKey) {
		t.Error("the shared key changed, so no client gets in any more")
	}
	// What surrounds a key never comes along.
	again, err := OpenvpnSharedKey("up /bin/sh\n"+key+"\nplugin x.so", false)
	if err != nil || again != key {
		t.Errorf("%v %q", err, again)
	}
}
