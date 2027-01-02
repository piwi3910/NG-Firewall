package render

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func home() model.Config {
	none, static := api.InterfaceModeNone, api.InterfaceModeStatic
	c := model.Config{
		Interfaces: []api.Interface{
			{Name: "eth0", Type: api.InterfaceTypeEthernet, Mode: none},
			{Name: "eth1", Type: api.InterfaceTypeEthernet, Mode: none},
			{Name: "eth2", Type: api.InterfaceTypeEthernet, Mode: none},
			{Name: "dsl", Type: api.InterfaceTypePppoe, Mode: none, Parent: model.Ptr("eth0"), Username: model.Ptr("u"), Password: model.Ptr("p"), RequestPrefix: model.Ptr(56)},
			{Name: "lan", Type: api.InterfaceTypeBond, Mode: static, Members: &[]string{"eth1", "eth2"}, Addresses: &[]string{"192.168.1.1/24"}, PrefixFrom: model.Ptr("dsl")},
			{Name: "iot", Type: api.InterfaceTypeVlan, Mode: static, Parent: model.Ptr("lan"), VlanId: model.Ptr(20), Addresses: &[]string{"192.168.20.1/24"}, PrefixFrom: model.Ptr("dsl")},
			{Name: "far", Type: api.InterfaceTypeVlan, Mode: static, Parent: model.Ptr("lan"), VlanId: model.Ptr(300), PrefixFrom: model.Ptr("dsl")},
		},
		Zones: []api.Zone{{Name: "in", Interfaces: []string{"lan"}, Access: &[]api.ZoneAccess{"dns", "https"}}},
		Dhcp: []api.DhcpServer{{Interface: "lan", Start: "192.168.1.10", End: "192.168.1.20", Options: &[]api.DhcpOption{
			{Code: "66", Value: "192.168.1.5"}, {Code: "3", Value: ""}, {Code: "43", Value: "01:04", Always: model.Ptr(true)}}}},
		DhcpRelay: &[]api.DhcpRelay{{Interface: "iot", Servers: &[]string{"192.168.1.9"}}},
		Dns:       api.Dns{Forwarders: []string{"9.9.9.9"}, Domains: &[]api.ForwardDomain{{Name: "corp.example", Servers: &[]string{"192.168.1.8"}}}},
		Ntp:       api.Ntp{Servers: []string{"pool.ntp.org", "192.0.2.1"}},
		System:    api.System{Hostname: "fw"},
	}
	model.Normalize(&c)
	return c
}

func contains(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(text, l) {
			t.Errorf("%q is missing in\n%s", l, text)
		}
	}
}

func TestHomeNetwork(t *testing.T) {
	c := home()
	if p := model.Validate(c); len(p) > 0 {
		t.Fatalf("%+v", p)
	}
	r := Render(c, objects.Contents{})
	file := func(n string) string { return r.Files[n].Content }
	contains(t, file(NetworkDir+"/10-kvguard-lan.netdev"), "Kind=bond", "Mode=802.3ad")
	contains(t, file(NetworkDir+"/10-kvguard-eth1.network"), "Bond=lan")
	contains(t, file(NetworkDir+"/10-kvguard-dsl.network"), "PrefixDelegationHint=::/56", "KeepConfiguration=yes")
	contains(t, file(NetworkDir+"/10-kvguard-iot.network"), "UplinkInterface=dsl\nSubnetId=0x14")
	contains(t, file(NetworkDir+"/10-kvguard-lan.network"), "SubnetId=0x0")
	contains(t, file(NetworkDir+"/10-kvguard-far.network"), "SubnetId=0x1") // VLAN 300 does not fit in a /56
	contains(t, file(DnsmasqFile), "server=9.9.9.9\n", "server=/corp.example/192.168.1.8", "rebind-domain-ok=/corp.example/",
		"dhcp-option=tag:if-lan,66,\"192.168.1.5\"\n", "dhcp-option=tag:if-lan,3\n", "dhcp-option-force=tag:if-lan,43,01:04\n",
		"dhcp-relay=192.168.20.1,192.168.1.9\n", "constructor:lan,ra-stateless", "constructor:iot,ra-stateless", "tag:if6-iot,option6:dns-server\n")
	if s := file(DnsmasqFile); strings.Contains(s, "option:router") || strings.Contains(s, "no-dhcp-interface=iot") {
		t.Error(s)
	}
	if got := FastPathPorts(c); !slices.Equal(got, []string{"eth0", "lan"}) {
		t.Errorf("fast path: %v", got)
	}
	c.Shaping = &[]api.Shaping{{Interface: "dsl", DownloadMbit: 900, UploadMbit: 900}}
	if got := FastPathPorts(c); !slices.Equal(got, []string{"lan"}) {
		t.Errorf("fast path with shaping: %v", got)
	}
	c.Shaping = &[]api.Shaping{{Interface: "iot", DownloadMbit: 900, UploadMbit: 900}}
	if got := FastPathPorts(c); !slices.Equal(got, []string{"eth0"}) {
		t.Errorf("fast path with a shaped VLAN: %v", got)
	}
}

func TestEncryptedDNSNeverFallsBack(t *testing.T) {
	c := home()
	units := func(r Rendered) (out []string) {
		for _, u := range r.Units {
			out = append(out, u.Name)
		}
		return out
	}
	if slices.Contains(units(Render(c, nil)), "kvguard-unbound.service") {
		t.Error("runs without need")
	}
	c.Dns.EncryptedForwarders = &[]api.EncryptedForwarder{{Name: "dns.quad9.net", Addresses: &[]string{"9.9.9.9", "2620:fe::fe"}}}
	r := Render(c, nil)
	if !slices.Contains(units(r), "kvguard-unbound.service") {
		t.Error("does not run")
	}
	s := r.Files[DnsmasqFile].Content
	contains(t, s, "server=127.0.0.1#5335\n", "server=/pool.ntp.org/9.9.9.9\n")
	if strings.Contains(s, "server=9.9.9.9\n") {
		t.Error("plain DNS is still in use")
	}
	contains(t, r.Files[unboundFile].Content, "forward-addr: 9.9.9.9@853#dns.quad9.net", "forward-addr: 2620:fe::fe@853#dns.quad9.net")
}
