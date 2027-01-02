package render

import (
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func TestKnownServicesInPolicies(t *testing.T) {
	c := home()
	c.Services = nil
	c.Policies = []api.Policy{{Name: "p", From: "in", To: model.Firewall, Services: &[]string{"ipsec", "pptp", "rdp"}, Action: api.PolicyActionAllow}}
	contains(t, Ruleset(model.Effective(c), objects.Contents{}, nil),
		"tcp dport { 1723, 3389 } ", "udp dport { 500, 3389, 4500 } ", "meta l4proto esp ", "meta l4proto gre ")
}

func TestDhcpOptionsAndNetworkBoot(t *testing.T) {
	c := model.Config{
		Interfaces: []api.Interface{{Name: "lan", Type: api.InterfaceTypeEthernet, Mode: api.InterfaceModeStatic, Addresses: &[]string{"192.168.1.1/24"}}},
		Dhcp: []api.DhcpServer{{
			Interface: "lan", Start: "192.168.1.100", End: "192.168.1.200", Gateway: model.Ptr("192.168.1.2"), NtpServers: &[]string{"192.168.1.5"}, Domain: model.Ptr("lab.example"),
			Boot:         &api.DhcpBoot{Bios: model.Ptr("undionly.kpxe"), HttpUrl: model.Ptr("http://192.168.1.9/ipxe.efi")},
			Options:      &[]api.DhcpOption{{Code: "tftp-server", Value: "http://phones.example/boot", Always: model.Ptr(true)}},
			Reservations: &[]api.Reservation{{Name: "phone", Mac: "02:00:00:00:00:01", Address: "192.168.1.20", Options: &[]api.DhcpOption{{Code: "router"}, {Code: "static-routes", Value: "10.0.0.0/8 via 192.168.1.3"}}}},
		}},
	}
	got, rules := dnsmasq(c), strings.Join(tftpRules(c), "\n")
	for _, want := range []string{
		"dhcp-option=tag:if-lan,option:router,192.168.1.2\n",
		"dhcp-option=tag:if-lan,option:ntp-server,192.168.1.5\n",
		`dhcp-option=tag:if-lan,option:domain-name,"lab.example"`,
		`dhcp-option-force=tag:if-lan,66,"http://phones.example/boot"`,
		`dhcp-boot=tag:if-lan,tag:!boot-ipxe,tag:boot-bios,"undionly.kpxe",,192.168.1.1`,
		`dhcp-boot=tag:if-lan,tag:!boot-ipxe,tag:boot-http,"http://192.168.1.9/ipxe.efi"` + "\n",
		"dhcp-option=tag:device-lan-phone,3\n",
		"dhcp-option=tag:device-lan-phone,121,10.0.0.0/8,192.168.1.3\n", // without a gateway there is no default route
		"enable-tftp=lan\ntftp-root=/var/lib/kvguard-tftp\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	if !strings.Contains(dhcpHosts(c), "02:00:00:00:00:01,set:device-lan-phone,192.168.1.20,phone\n") {
		t.Error(dhcpHosts(c))
	}
	if rules != `iifname { "lan" } udp dport 69 accept` {
		t.Error(rules)
	}
	c.Dhcp[0].Boot.Server = model.Ptr("192.168.1.9")
	if strings.Contains(dnsmasq(c), "tftp-root") || tftpRules(c) != nil {
		t.Error("the TFTP server runs for a network that uses another one")
	}
}
