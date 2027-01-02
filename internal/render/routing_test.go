package render_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const ports = `
interface eth2 type ethernet mode static address 10.0.12.1/24 address 2001:db8:12::1/64
interface eth3 type ethernet mode static address 198.18.0.2/24
zone core interface eth2
zone second interface eth3
address partners type dynamic
`

// config runs set commands on a new firewall with eth0 outside, eth1 inside,
// eth2 to another router and eth3 to a second provider. Reporting is off, which
// would look into every connection. See TestReporting.
func config(t *testing.T, commands string) model.Config {
	t.Helper()
	first := engine.FirstConfig([]string{"eth0", "eth1"})
	first.Reporting = nil
	x, err := conf.ToTree(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(ports+commands), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		ws, err := conf.Split(l)
		if err == nil {
			err = conf.SetOlder(x, ws)
		}
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	c, err := conf.FromTree(x)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func result(t *testing.T, commands string, partners ...string) render.Rendered {
	t.Helper()
	c := config(t, commands)
	for _, p := range model.Validate(c) {
		t.Errorf("problem at %s: %s", strings.Join(p.Path, " "), p.Message)
	}
	have := objects.Contents{}
	for _, p := range partners {
		r, err := ipset.Parse(p)
		if err != nil {
			t.Fatal(err)
		}
		have["partners"] = append(have["partners"], r)
	}
	return render.Render(c, have)
}

func has(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("no %q in:\n%s", w, text)
		}
	}
}

func lacks(t *testing.T, text string, not ...string) {
	t.Helper()
	for _, w := range not {
		if strings.Contains(text, w) {
			t.Errorf("%q in:\n%s", w, text)
		}
	}
}

func network(r render.Rendered, name string) string {
	return r.Files[render.NetworkDir+"/"+render.FilePrefix+name].Content
}

func runsFrr(r render.Rendered) bool {
	return slices.ContainsFunc(r.Units, func(u render.Unit) bool { return u.Name == render.FrrUnit })
}

func TestNothingRunsWithoutRouting(t *testing.T) {
	r := result(t, "")
	if runsFrr(r) {
		t.Error("FRRouting runs")
	}
	lacks(t, r.Files[render.FrrDaemonsFile].Content, "d=yes")
	lacks(t, r.Files[render.FrrFile].Content, "router")
	lacks(t, r.Ruleset(nil), "ct mark", "ct zone", "sdifname", "route_new", "dport 179")
}

func TestRoutingProtocols(t *testing.T) {
	r := result(t, `
route 10.77.0.0/16 gateway 10.0.12.9
routing router-id 10.0.0.1
routing bgp as 65001 network 10.1.0.0/16 redistribute static
routing bgp neighbor 10.0.12.2 as 65002 password s3cret bfd accept partners description "the  other one"
routing bgp neighbor 2001:db8:12::2 as 65002
routing ospf ipv6 redistribute connected default-route
routing ospf interface eth2 area 5 cost 5
routing ospf area 5 type totally-stub
routing isis area 49.0001
routing isis interface eth2 password isispw
routing rip interface eth2 password rippw
`, "10.66.0.0/16", "2001:db8:66::/48")
	if !runsFrr(r) {
		t.Fatal("FRRouting does not run")
	}
	if f := r.Files[render.FrrFile]; f.Mode != 0o600 {
		t.Errorf("a file with passwords has mode %o", f.Mode)
	}
	has(t, r.Files[render.FrrFile].Content,
		"router bgp 65001\n bgp router-id 10.0.0.1",
		" neighbor 10.0.12.2 password s3cret", " neighbor 10.0.12.2 description the other one", " neighbor 10.0.12.2 bfd\n",
		"ip prefix-list accept-10.0.12.2 seq 5 permit 10.66.0.0/16 le 32", "  neighbor 10.0.12.2 route-map accept-10.0.12.2 in",
		"  redistribute kernel route-map static4", "ip prefix-list static4 seq 5 permit 10.77.0.0/16\n",
		" ip ospf area 0.0.0.5", " ipv6 ospf6 area 0.0.0.5", " area 0.0.0.5 stub no-summary",
		" net 49.0001.0100.0000.0001.00", " isis password md5 isispw", " ip rip authentication string rippw")
	has(t, r.Files[render.FrrDaemonsFile].Content, "bgpd=yes", "ospfd=yes", "ospf6d=yes", "isisd=yes", "ripd=yes", "ripngd=no", "bfdd=yes")
	has(t, r.Ruleset(nil), "ip saddr 10.0.12.2", "tcp dport 179 accept", `iifname { "eth2" } meta l4proto 89 accept`)
}

// FRRouting keeps the settings of an interface that the file does not name.
func TestInterfaceWithoutProtocol(t *testing.T) {
	r := result(t, "routing ospf interface eth2")
	has(t, r.Files[render.FrrFile].Content, "interface eth2\n ip ospf area", "interface eth3\nexit\n")
}

// A list that is empty must let nothing through, not everything.
func TestEmptyObjectAcceptsNothing(t *testing.T) {
	r := result(t, "routing bgp as 65001 neighbor 10.0.12.2 as 65002 accept partners")
	has(t, r.Files[render.FrrFile].Content, "ip prefix-list accept-10.0.12.2 seq 5 deny any")
}

func TestAddressesAsFRRoutingWritesThem(t *testing.T) {
	r := result(t, `
routing bgp as 65001 network 2001:DB8:AA::/48
routing bgp neighbor 2001:DB8:12:0::2 as 65002 multihop 1 accept partners evpn
`, "2001:db8:66::/48")
	f := r.Files[render.FrrFile].Content
	has(t, f, " neighbor 2001:db8:12::2 remote-as 65002", "route-map accept-2001:db8:12::2 in", "network 2001:db8:aa::/48", "l2vpn evpn\n  neighbor 2001:db8:12::2 activate")
	lacks(t, f, "DB8", "ebgp-multihop")
}

func TestIsisWithNetworkFromProvider(t *testing.T) {
	r := result(t, `
interface eth0 mode dhcp request-prefix 56
interface eth2 prefix-from eth0
routing router-id 10.0.0.1
routing isis area 49.0001
routing isis interface eth2
`)
	has(t, r.Files[render.FrrFile].Content, "ip router isis kvguard", "ipv6 router isis kvguard")
}

// The kernel shows a VRF as the source of packets that leave, and knows its
// addresses only together with an interface.
func TestPrefixNatInVrf(t *testing.T) {
	r := result(t, `
vrf red interface eth3
source-nat a from second to core inside-prefix fd00:1::/56 outside-prefix 2001:db8:1::/56
source-nat b to second inside-prefix fd00:2::/56 outside-prefix 2001:db8:2::/56
`)
	rules := r.Ruleset(nil)
	has(t, rules, `iifname { "red" } oifname { "eth2" } ip6 saddr fd00:1::/56`,
		`iifname { "eth2" } fib daddr type != local ip6 daddr 2001:db8:1::/56`,
		`iifname { "eth3" } fib daddr . iif type != local ip6 daddr 2001:db8:2::/56`)
	loads(t, rules)
}

func TestTunnelOverPPPoE(t *testing.T) {
	r := result(t, `
interface v7 type vlan parent eth0 vlan-id 7 mode none
interface wan type pppoe parent v7 mode none username a password b
interface x type vxlan mode static address 10.255.0.9/30 tunnel remote 203.0.113.9 id 100
interface y type vxlan mode static address 10.255.0.13/30 tunnel remote 10.0.12.9 id 101
`)
	has(t, network(r, "x.network"), "MTUBytes=1442")
	has(t, network(r, "y.network"), "MTUBytes=1450")
}

func TestVrf(t *testing.T) {
	r := result(t, `
vrf red interface eth3 route 10.8.0.0/16 gateway 198.18.0.9
vrf red routing bgp as 65001 neighbor 198.18.0.9 as 65003
policy red-out from second to core
`)
	has(t, network(r, "red.netdev"), "Kind=vrf", "Table=")
	has(t, network(r, "eth3.network"), "VRF=red", "Destination=10.8.0.0/16")
	has(t, r.Files[render.FrrFile].Content, "router bgp 65001 vrf red")
	has(t, r.Ruleset(nil), `iifname { "red", "eth3" } ct zone set`, `meta sdifname . oifname vmap { "eth3" . "eth2"`)
}

func TestPolicyRoutes(t *testing.T) {
	r := result(t, `
service work protocol tcp port 443
route-policy exception from inside destination partners normal
route-policy work from inside source partners service work gateway 198.18.0.1 strict
`, "192.168.1.50")
	rules := r.Ruleset([]string{"eth0"})
	has(t, rules, `iifname { "eth1" } ip daddr @a4_partners return`, "ip saddr @a4_partners tcp dport { 443 } ct mark set ct mark and 0xffffff or 0x",
		"elements = { 192.168.1.50 }")
	has(t, rules, "fib saddr . mark . iif oif missing drop")
	lacks(t, rules, "ip6 saddr @a6_partners tcp", `iifname "eth3" meta nfproto ipv6`)
	has(t, network(r, "eth3.network"), "Gateway=198.18.0.1\nTable=20", "[RoutingPolicyRule]", "SuppressPrefixLength=0")
	has(t, network(r, "eth0.network"), "Type=blackhole")
	if a, b := strings.Index(rules, "ip daddr @a4_partners return"), strings.Index(rules, "ip saddr @a4_partners tcp"); a > b {
		t.Error("policy routes are out of order")
	}
}

func TestTunnels(t *testing.T) {
	r := result(t, `
interface g type gre mode static address 10.255.0.1/30 tunnel remote 203.0.113.9 id 7
interface i6 type ipip mode static address 10.255.0.5/30 tunnel remote 2001:db8::9 local 2001:db8::1
interface x type vxlan mode static address 10.255.0.9/30 tunnel remote 203.0.113.9 id 100
interface n type geneve mode static address 10.255.0.13/30 tunnel remote 203.0.113.9 id 101
interface l type l2tp mode static address 10.255.0.17/30 tunnel local 192.168.1.1 remote 203.0.113.9 id 5 port 1701
`)
	has(t, network(r, "g.netdev"), "Kind=gre", "Remote=203.0.113.9", "Key=7")
	has(t, network(r, "i6.netdev"), "Kind=ip6tnl", "Mode=any")
	has(t, network(r, "x.netdev"), "Kind=vxlan", "VNI=100", "DestinationPort=4789")
	has(t, network(r, "x.network"), "MTUBytes=1450")
	has(t, network(r, "n.netdev"), "Kind=geneve", "Id=101")
	has(t, network(r, "l.netdev"), "Name=l2tp-5\nKind=l2tp", "[L2TPSession]\nName=l\n", "TunnelId=5", "SessionId=5", "UDPSourcePort=1701")
	has(t, r.Ruleset(nil), "ip saddr 203.0.113.9 meta l4proto gre accept", "ip saddr 203.0.113.9 udp dport 4789 accept",
		"ip saddr 203.0.113.9 udp dport 6081 accept", "ip saddr 203.0.113.9 udp dport 1701 accept")
}

func TestRoutingProblems(t *testing.T) {
	for commands, want := range map[string]string{
		"interface g type gre mode static address 10.255.0.1/30":                                       "tunnel remote",
		"interface l type l2tp mode none tunnel remote 203.0.113.9 id 5":                               "tunnel local",
		"interface g type gre mode none tunnel remote 2001:db8::9":                                     "tunnel local",
		"interface g type gre mode dhcp tunnel remote 203.0.113.9":                                     "mode",
		"interface e1 type vxlan mode none tunnel remote 203.0.113.9":                                  "tunnel id",
		"interface gre0 type gre mode none tunnel remote 203.0.113.9":                                  "interfaces gre0",
		"vrf eth0 interface eth3":                                                                      "vrfs eth0",
		"vrf red interface eth3\nvrf blue interface eth3":                                              "vrfs blue interfaces",
		"vrf red interface eth1":                                                                       "access",
		"route-policy a from inside gateway 172.16.0.1":                                                "policyRoutes a gateway",
		"route-policy a from inside interface eth3":                                                    "policyRoutes a interface",
		"route-policy a from inside":                                                                   "policyRoutes a gateway",
		"vrf red interface eth3\nroute-policy a from inside interface eth3":                            "policyRoutes a interface",
		"routing bgp neighbor 10.0.12.2 as 65002":                                                      "routing bgp as",
		"routing bgp as 65001 neighbor 10.0.12.2 as 65002 password \"two words\"":                      "password",
		"routing ospf interface eth9":                                                                  "routing ospf interfaces eth9",
		"routing isis interface eth2":                                                                  "routing isis area",
		"routing ospf interface eth2 area a.b":                                                         "area",
		"vrf red interface eth3 route 10.8.0.0/16 gateway 10.0.12.9":                                   "vrfs red routes 10.8.0.0/16 gateway",
		"vrf red interface eth3 route 10.8.0.0/16 gateway 198.18.0.9 monitor m backup-gateway 8.8.8.8": "backupGateway",
	} {
		found := false
		var got []string
		for _, p := range model.Validate(config(t, commands)) {
			path := strings.Join(p.Path, " ")
			got = append(got, path+": "+p.Message)
			found = found || strings.Contains(path, want)
		}
		if !found {
			t.Errorf("%s\nshould be a problem at %q, got %q", commands, want, got)
		}
	}
}
