package engine

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/wifi"
)

// Ports returns the physical network ports of the machine, in name order.
func Ports() []string {
	ifs, _ := net.Interfaces()
	var out []string
	for _, i := range ifs {
		if strings.HasPrefix(i.Name, "ww") {
			continue // a modem, which needs settings from the user
		}
		sys := filepath.Join("/sys/class/net", i.Name)
		if _, err := os.Stat(filepath.Join(sys, "device")); err != nil {
			continue
		}
		// On boards with a switch, this is the processor's side of it. The
		// ports of the switch are interfaces of their own.
		if _, err := os.Stat(filepath.Join(sys, "dsa")); err == nil {
			continue
		}
		// A virtual function is for a container, and its card is here already.
		if _, err := os.Stat(filepath.Join(sys, "device/physfn")); err == nil {
			continue
		}
		out = append(out, i.Name)
	}
	slices.Sort(out)
	return out
}

// FirstConfig makes the configuration of a new firewall. With two or more
// ports, the first faces the internet and the second serves an inside network.
// With one port, that port is the inside, so the firewall can be reached.
func FirstConfig(ports []string) model.Config {
	c := model.Config{
		System: api.System{Hostname: "kvguard"},
		Dns:    api.Dns{Forwarders: []string{"9.9.9.9", "1.1.1.1"}, Domain: model.Ptr("home.arpa")},
		Ntp:    api.Ntp{Servers: []string{"0.debian.pool.ntp.org", "1.debian.pool.ntp.org", "2.debian.pool.ntp.org"}},
	}
	access := []api.ZoneAccess{api.ZoneAccessHttps, api.ZoneAccessSsh, api.ZoneAccessPing, api.ZoneAccessDns, api.ZoneAccessNtp}
	inside := api.Zone{Name: "inside", Interfaces: []string{}, Access: &access}
	outside := api.Zone{Name: "outside", Interfaces: []string{}}
	// Wi-Fi needs a name and a password first, so its cards are neither side.
	cables := slices.DeleteFunc(slices.Clone(ports), wifi.IsCard)
	for i, p := range cables {
		port := api.Interface{Name: p, Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeNone}
		// A full queue drops packets instead of stopping the whole link, which keeps
		// the delay short.
		port.FlowControl = model.Ptr(api.InterfaceFlowControlOff)
		switch {
		case i == 0:
			port.Mode = api.InterfaceModeDhcp
			if len(cables) > 1 {
				// Most providers with IPv6 give a /56 or let us have less.
				port.RequestPrefix = model.Ptr(56)
				outside.Interfaces = append(outside.Interfaces, p)
			} else {
				inside.Interfaces = append(inside.Interfaces, p)
			}
		case i == 1:
			port.Mode = api.InterfaceModeStatic
			port.Addresses = &[]string{"192.168.1.1/24"}
			port.PrefixFrom = model.Ptr(cables[0])
			inside.Interfaces = append(inside.Interfaces, p)
			c.Dhcp = []api.DhcpServer{{Interface: p, Start: "192.168.1.100", End: "192.168.1.249"}}
		}
		c.Interfaces = append(c.Interfaces, port)
	}
	for _, p := range ports {
		if !slices.Contains(cables, p) {
			c.Interfaces = append(c.Interfaces, api.Interface{Name: p, Type: api.InterfaceTypeWifi, Mode: api.InterfaceModeNone})
		}
	}
	c.Zones = []api.Zone{outside, inside}
	c.Policies = []api.Policy{{Name: "inside-to-internet", From: "inside", To: "outside", Action: api.PolicyActionAllow}}
	c.Standards = &[]api.Standard{{Name: "internet", To: "outside", Sender: &api.PolicySender{Use: model.Ptr(api.PolicySenderUseOutgoing)}}}
	c.Reporting = &api.Reporting{Enabled: model.Ptr(true)}
	c.Behaviour = &api.Behaviour{Enabled: model.Ptr(true)}
	c.Incidents = &api.Incidents{Enabled: model.Ptr(true)}
	c.Users = []api.User{{Name: model.AdminUser, Role: model.Ptr(api.RoleAdmin)}}
	model.Modernize(&c)
	return c
}
