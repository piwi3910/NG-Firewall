package render_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestFirstConfigHasIPv6(t *testing.T) {
	r := result(t, "")
	has(t, net(r, "eth0"), "DHCP=yes", "PrefixDelegationHint=::/56", "UseDomains=no\nUseRoutePrefix=no\n")
	has(t, net(r, "eth1"), "UplinkInterface=eth0")
	has(t, r.Files[render.DnsmasqFile].Content, "constructor:eth1,ra-stateless,ra-names")
}

func TestPrefixWithFixedIPv4(t *testing.T) {
	fixed := "interface eth0 mode static address 203.0.113.2/24\n"
	r := result(t, fixed)
	has(t, net(r, "eth0"), "Address=203.0.113.2/24", "DHCP=ipv6\nIPv6AcceptRA=yes", "PrefixDelegationHint=::/56")
	lacks(t, net(r, "eth0"), "UseGateway=no")
	has(t, r.Ruleset(nil), `iifname { "eth0" } ip6 saddr fe80::/10 udp dport 546`)
	r = result(t, fixed+"route ::/0 gateway 2001:db8:1::1\ninterface eth0 address 2001:db8:1::2/64")
	has(t, net(r, "eth0"), "UseGateway=no")
}

func TestIPv6Translation(t *testing.T) {
	r := result(t, `
destination-nat web from outside protocol tcp port 8443 target 2001:db8:2::10 target-port 443
destination-nat four from outside protocol tcp port 80 target 192.168.1.10
source-nat backup to outside ipv6 true
source-nat sites to second inside-prefix fd00:1::/56 outside-prefix 2001:db8:1::/56`)
	has(t, r.Ruleset(nil),
		"meta nfproto ipv6 fib daddr type local tcp dport 8443 dnat ip6 to [2001:db8:2::10]:443",
		"meta nfproto ipv4 fib daddr type local tcp dport 80 dnat ip to 192.168.1.10",
		"meta nfproto ipv6 masquerade",
		"ip6 saddr fd00:1::/56 snat ip6 prefix to ip6 saddr map { fd00:1::/56 : 2001:db8:1::/56 }",
		"fib daddr type != local ip6 daddr 2001:db8:1::/56 dnat ip6 prefix to ip6 daddr map { 2001:db8:1::/56 : fd00:1::/56 }")
	loads(t, r.Ruleset(nil))
}

const translate = `
interface eth1 address 2001:db8:2::1/64
nat64 enabled true zone outside ipv6-only-network eth1
`

func TestNat64(t *testing.T) {
	c := config(t, translate)
	c.Interfaces[3].Addresses = &[]string{"192.0.2.2/24"} // the translator needs the other network
	if p := model.Validate(c); len(p) > 0 {
		t.Fatalf("%+v", p)
	}
	bad, _ := ipset.Parse("198.51.100.0/24")
	r := render.Render(c, objects.Contents{"partners": {bad}})
	has(t, r.Files[render.Nat64File].Content, "prefix 64:ff9b::/96", "dynamic-pool 198.18.0.0/16")
	has(t, r.Files[render.Dns64File].Content, "dns64-prefix: 64:ff9b::/96", "forward-addr: 127.0.0.1\n")
	has(t, r.Files[render.DnsmasqFile].Content, "dhcp-option=tag:if-eth1,108,00:00:07:08")
	has(t, net(r, "nat64"), "Destination=64:ff9b::/96", "Destination=198.18.0.0/16")
	has(t, r.Ruleset(nil), `iifname "nat64" oifname`, "redirect to :5364", "dport 5364 ct original proto-dst 53 accept")
	loads(t, r.Ruleset(nil))

	// An object with IPv4 addresses holds what stands for them as well.
	out := render.WithNat64(c, objects.Contents{"partners": {bad}})["partners"]
	want, _ := ipset.Parse("64:ff9b::c633:6400/120")
	if len(out) != 2 || out[0] != bad && out[1] != bad || out[0] != want && out[1] != want {
		t.Errorf("%v", out)
	}

	for name, args := range map[string][]string{render.Dns64File: {"unbound-checkconf"}, render.DnsmasqFile: {"dnsmasq", "--test", "--conf-file"}} {
		if _, err := exec.LookPath(args[0]); err != nil {
			t.Logf("%s was not checked, which needs %s", name, args[0])
			continue
		}
		f := filepath.Join(t.TempDir(), "conf")
		if err := os.WriteFile(f, []byte(r.Files[name].Content), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args[:len(args):len(args)], f)
		if args[0] == "dnsmasq" {
			args = []string{"dnsmasq", "--test", "--conf-file=" + f}
		}
		if b, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, b)
		}
	}
}

func TestNothingTranslatesWhenOff(t *testing.T) {
	r := result(t, "")
	for _, f := range []string{render.Nat64File, render.Dns64File} {
		if _, ok := r.Files[f]; ok {
			t.Errorf("%s is there", f)
		}
	}
	lacks(t, r.Ruleset(nil), "nat64", "5364")
}

func TestAssignedIPv6(t *testing.T) {
	r := result(t, `
interface eth1 address 2001:db8:2::1/64
dhcp eth1 ipv6 both reservation nas mac 00:11:22:33:44:55 address 192.168.1.10 host-part ::10`)
	has(t, r.Files[render.DnsmasqFile].Content, "::1000,::ffff,constructor:eth1,slaac,64,720m")
	has(t, r.Files[render.DhcpHostsFile].Content, "00:11:22:33:44:55,192.168.1.10,[::10],nas")
}

func TestTunnelsBetweenFamilies(t *testing.T) {
	r := result(t, `
interface six type sit mode static address 2001:db8:9::2/64 tunnel remote 198.51.100.9 local 203.0.113.2
interface four type dslite mode none tunnel remote aftr.example.net
zone outside interface four
zone outside interface six`)
	has(t, r.Files[render.NetworkDir+"/"+render.FilePrefix+"six.netdev"].Content, "Kind=sit", "Remote=198.51.100.9")
	has(t, net(r, "four"), "Unmanaged=yes")
	loads(t, r.Ruleset(nil))
}

func TestCarriers(t *testing.T) {
	r := result(t, `
interface eth1 prefix-from six
interface six type 6rd mode none tunnel remote 203.0.113.1
interface six provider-rule ipv6-prefix 2001:db8::/32 ipv4-prefix 203.0.113.0/24
interface four type map-t mode none tunnel remote 2001:db8:ffff::/64
interface four provider-rule ipv6-prefix 2001:db8::/40 ipv4-prefix 192.0.2.0/24 ea-length 16
zone outside interface six
zone outside interface four`)
	rules := r.Ruleset(nil)
	has(t, rules, "ipv4 meta l4proto 41 accept", `ipv6 iifname "four" accept`, `ipv6 oifname "four" ip6 saddr 2001:db8:ffff::/64 accept`)
	has(t, r.Files[render.DnsmasqFile].Content, "constructor:eth1")
	lacks(t, net(r, "eth1"), "DHCPPrefixDelegation")
	loads(t, rules)
}

func TestRelayAndTelevision(t *testing.T) {
	r := result(t, `
dhcp-relay eth2 server 10.0.0.9 server 2001:db8:9::9
igmp-proxy upstream eth0 downstream eth1 ipv6 true`)
	rules := r.Ruleset(nil)
	has(t, rules, "ip6 saddr { 2001:db8:9::/64 } udp dport 547 accept", "mld2-listener-report")
	has(t, r.Files[render.DnsmasqFile].Content, "dhcp-relay=2001:db8:12::1,2001:db8:9::9", "dhcp-relay=10.0.12.1,10.0.0.9")
	has(t, net(r, "eth2"), "IPv6SendRA=yes", "Managed=yes", "Prefix=2001:db8:12::/64\nAddressAutoconfiguration=no")
	loads(t, rules)
}

// Guests who did not sign in must not get out by way of the translation.
func TestGuestsBeforeTranslation(t *testing.T) {
	c := config(t, `
nat64 enabled true zone outside ipv6-only-network eth2
address shop type static value 198.51.100.8
zone core access dns
guest-access enabled true zone core method terms allow shop`)
	c.Interfaces[3].Addresses = &[]string{"192.0.2.2/24"} // the translator needs the other network
	if p := model.Validate(c); len(p) > 0 {
		t.Fatalf("%+v", p)
	}
	r := render.Render(c, objects.Contents{})
	rules := r.Ruleset(nil)
	gate, way := strings.Index(rules, "jump guest_forward"), strings.Index(rules, `iifname "nat64" oifname`)
	if gate < 0 || way < 0 || gate > way {
		t.Errorf("the check is at %d, the translation at %d", gate, way)
	}
	has(t, r.Files[render.DnsmasqFile].Content+rules, "ip6 daddr @a6_shop return")
	loads(t, rules)
}

func TestIPv6Problems(t *testing.T) {
	for commands, want := range map[string]string{
		"nat64 enabled true": "nat64 zone",
		"nat64 enabled true zone outside prefix 2001:db8::/64":                                                                 "nat64 prefix",
		"nat64 enabled true zone outside ipv6-only-network eth2":                                                               "nat64 ipv6OnlyNetworks",
		"source-nat a to outside inside-prefix fd00:1::/56 outside-prefix 2001:db8:1::/64":                                     "sourceNat a outsidePrefix",
		"destination-nat a from outside protocol tcp port 1 address 203.0.113.2 target 2001:db8:2::10":                         "destinationNat a address",
		"interface a type dslite mode none tunnel remote 192.0.2.1":                                                            "interfaces a tunnel remote",
		"interface a type dslite mode none tunnel remote x.example\ninterface b type dslite mode none tunnel remote y.example": "interfaces b type",
		"interface a type sit mode static address 10.0.0.1/30 tunnel remote 192.0.2.1":                                         "interfaces a addresses",
		"address a type interface":                                       "addresses a interfaces",
		"address a type interface interface eth1 host-part 2001:db8::1":  "addresses a hostPart",
		"interface eth0 mode none":                                       "interfaces eth0 requestPrefix",
		"dhcp eth1 reservation nas mac 00:11:22:33:44:55 host-part ::10": "dhcp eth1 reservations nas hostPart",
		"interface a type map-e mode none tunnel remote 2001:db8::1\ninterface a provider-rule ipv6-prefix 2001:db8::/32 ipv4-prefix 192.0.2.0/24 ea-length 4":  "interfaces a providerRule eaLength",
		"interface a type map-t mode none tunnel remote 2001:db8::1\ninterface a provider-rule ipv6-prefix 2001:db8::/32 ipv4-prefix 192.0.2.0/24 ea-length 16": "interfaces a tunnel remote",
		"interface a type 6rd mode none tunnel remote 192.0.2.1\ninterface a provider-rule ipv6-prefix 2001:db8::/40":                                           "interfaces a providerRule ipv6Prefix",
		"interface eth0 provider-rule ea-length 3": "interfaces eth0 providerRule",
		"dhcp-relay eth3 server 2001:db8::9":       "dhcpRelay eth3",
	} {
		found := false
		var all []string
		for _, p := range model.Validate(config(t, commands)) {
			path := strings.Join(p.Path, " ")
			found = found || path == want
			all = append(all, path+": "+p.Message)
		}
		if !found {
			t.Errorf("%s\nno problem at %s, only %q", commands, want, all)
		}
	}
}

func net(r render.Rendered, name string) string {
	return r.Files[render.NetworkDir+"/"+render.FilePrefix+name+".network"].Content
}

func TestIPv4AndIPv6EachTheirOwnWay(t *testing.T) {
	const fixed = "mode static address 203.0.113.2/24 "
	for name, x := range map[string]struct {
		set        string
		has, lacks []string
	}{
		"fixed and announced":        {fixed + "ipv6-mode slaac", []string{"DHCP=no\nIPv6AcceptRA=yes\n", "DHCPv6Client=no\n", "Address=203.0.113.2/24\n"}, []string{"[DHCPv4]", "[DHCPv6]"}},
		"fixed, announced, a prefix": {fixed + "ipv6-mode slaac request-prefix 56", []string{"DHCP=ipv6\nIPv6AcceptRA=yes\n", "PrefixDelegationHint=::/56\nUseAddress=no\n"}, []string{"DHCPv6Client"}},
		"only DHCPv6":                {"mode none ipv6-mode dhcpv6", []string{"DHCP=ipv6\nIPv6AcceptRA=yes\n", "WithoutRA=solicit\n", "UseAutonomousPrefix=no\nDHCPv6Client=always\n", "LinkLocalAddressing=ipv6\n"}, []string{"[DHCPv4]", "UseAddress"}},
		"DHCP without IPv6":          {"mode dhcp ipv6-mode off", []string{"DHCP=ipv4\nIPv6AcceptRA=no\n", "LinkLocalAddressing=no\n", "[DHCPv4]"}, []string{"[DHCPv6]", "[IPv6AcceptRA]"}},
		"DHCP and a fixed IPv6":      {"mode dhcp ipv6-mode static address 2001:db8:1::2/64", []string{"DHCP=ipv4\nIPv6AcceptRA=no\n", "Address=2001:db8:1::2/64\n"}, []string{"[DHCPv6]"}},
		"only a fixed IPv6":          {"mode none ipv6-mode static address 2001:db8:1::2/64", []string{"DHCP=no\nIPv6AcceptRA=no\n", "LinkLocalAddressing=ipv6\n"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			c := config(t, "interface eth9 "+x.set+"\nzone outside interface eth9")
			r := render.Render(c, objects.Contents{})
			f := net(r, "eth9")
			has(t, f, x.has...)
			lacks(t, f, x.lacks...)
			loads(t, r.Ruleset(nil))
		})
	}
}

func TestIPv6OfPPPoE(t *testing.T) {
	dial := func(more string) (peer, network string) {
		c := config(t, "interface dsl type pppoe mode none parent eth3 username u password p "+more)
		c.Interfaces[3].Mode, c.Interfaces[3].Addresses = "none", nil
		r := render.Render(c, objects.Contents{})
		return r.Files[render.PeerDir+"/kvguard-dsl"].Content, net(r, "dsl")
	}
	peer, network := dial("ipv6-mode off")
	has(t, peer, "noipv6\n")
	if network != "" {
		t.Error(network)
	}
	peer, network = dial("ipv6-mode static address 2001:db8:1::2/64")
	has(t, peer, "+ipv6\n", "defaultroute6\n")
	has(t, network, "Address=2001:db8:1::2/64\n", "KeepConfiguration=yes\n", "IPv6AcceptRA=no\n")
	_, network = dial("ipv6-mode slaac")
	has(t, network, "IPv6AcceptRA=yes\n", "UseGateway=no\n")
}
