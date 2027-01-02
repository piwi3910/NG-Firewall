package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// The translator is tayga, a small program behind an interface of its own. A
// packet passes the firewall twice: with IPv6 on its way to the interface, and
// with IPv4 when it comes back out. Policies decide the first time, while the
// sender is still known. For that, sets of IPv4 addresses also hold the IPv6
// addresses that stand for them. The second time only checks the way out.
const (
	Nat64Unit = "kvguard-nat64.service"
	Nat64File = GeneratedDir + "/tayga.conf"
	Dns64Unit = "kvguard-dns64.service"
	Dns64File = GeneratedDir + "/dns64.conf"
	// Dns64Port is where questions of devices without IPv4 are answered.
	Dns64Port = 5364
	// dns64Sender is the address that the DNS64 service asks from. Its questions
	// go to the DNS filter while that works, and to dnsmasq otherwise.
	dns64Sender = "127.0.0.2"
)

func nat64(r *Rendered, c model.Config, _ objects.Contents) {
	_, on := model.Nat64(c)
	if !on {
		return
	}
	prefix, pool := model.Nat64Prefix(c), model.Nat64Pool
	r.Files[Nat64File] = File{Mode: 0o644, Content: header + fmt.Sprintf(
		"tun-device %s\nipv4-addr %s\nipv6-addr %s\nprefix %s\ndynamic-pool %s\n",
		model.Nat64Interface, pool.Addr().Next(), model.Nat64Host, prefix, pool)}
	base := NetworkDir + "/" + FilePrefix + model.Nat64Interface
	network := header + "[Match]\nName=" + model.Nat64Interface +
		"\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nConfigureWithoutCarrier=yes\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\nLLDP=no\n"
	for _, n := range []string{prefix.String(), pool.String(), model.Nat64Host.String() + "/128"} {
		network += "\n[Route]\nDestination=" + n + "\n"
	}
	r.Files[base+".network"] = File{Mode: 0o644, Content: network}
	r.Units = append(r.Units, Unit{Name: Nat64Unit, Files: []string{Nat64File}})

	if len(model.Ipv6Only(c)) == 0 {
		return
	}
	// It keeps no answers, because the service behind it does. Otherwise answers
	// of the DNS filter would stay after it changed or stopped.
	r.Files[Dns64File] = File{Mode: 0o644, Content: header + fmt.Sprintf(`server:
  interface: 0.0.0.0
  interface: ::0
  interface-automatic: yes
  port: %d
  access-control: 0.0.0.0/0 allow
  access-control: ::/0 allow
  do-daemonize: no
  username: ""
  chroot: ""
  directory: "/"
  pidfile: ""
  use-syslog: no
  logfile: ""
  do-not-query-localhost: no
  outgoing-interface: %s
  infra-host-ttl: 1
  infra-keep-probing: yes
  module-config: "dns64 iterator"
  dns64-prefix: %s
  unblock-lan-zones: yes
  insecure-lan-zones: yes
  local-zone: "home.arpa." nodefault
  local-zone: "test." nodefault
  local-zone: "invalid." nodefault
  msg-cache-size: 1m
  rrset-cache-size: 2m
  cache-max-ttl: 0
  cache-max-negative-ttl: 0
  hide-identity: yes
  hide-version: yes
remote-control:
  control-enable: no
forward-zone:
  name: "."
  forward-addr: 127.0.0.1
`, Dns64Port, dns64Sender, prefix)}
	r.Units = append(r.Units, Unit{Name: Dns64Unit, Files: []string{Dns64File}, Check: []string{"unbound-checkconf"},
		Answers: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), Dns64Port)})
}

// WithNat64 adds the IPv6 addresses that stand for IPv4 ones to all objects,
// so that policies about IPv4 addresses hold for translated traffic too.
func WithNat64(c model.Config, contents objects.Contents) objects.Contents {
	if _, on := model.Nat64(c); !on {
		return contents
	}
	out := objects.Contents{}
	for name, rs := range contents {
		out[name] = model.Embedded(model.Nat64Prefix(c), rs)
	}
	return out
}

// Nat64Zone is the zone that translated traffic belongs to, or nothing.
func Nat64Zone(c model.Config) string {
	n, on := model.Nat64(c)
	if !on {
		return ""
	}
	return model.Str(n.Zone)
}

// waysInto lists where traffic to a zone leaves, with the translator.
func (n *nft) waysInto(z api.Zone) []string {
	out := n.outOf(z.Interfaces)
	if z.Name == Nat64Zone(n.c) {
		out = append(out, model.Nat64Interface)
	}
	return out
}

// translated lets packets through that come out of the translator. Policies
// have decided about them before they went in.
func (n *nft) translated(zones map[string]api.Zone) {
	z, ok := zones[Nat64Zone(n.c)]
	if !ok {
		return
	}
	n.line("    meta nfproto ipv4 iifname %q ct state invalid drop", model.Nat64Interface)
	n.line("    meta nfproto ipv4 iifname %q oifname %s accept", model.Nat64Interface, quoted(n.outOf(z.Interfaces)))
	n.line("    meta nfproto ipv4 oifname %q ct state { established, related } accept", model.Nat64Interface)
	n.line("    meta nfproto ipv4 iifname %q drop", model.Nat64Interface)
	n.line("    meta nfproto ipv4 oifname %q drop", model.Nat64Interface)
}

// mapT lets the IPv6 side of a map-t interface through. Policies decide about
// the IPv4 side, and nothing else comes out of the translator.
func (n *nft) mapT() {
	for _, i := range n.c.Interfaces {
		if i.Type == api.InterfaceTypeMapT {
			n.line("    meta nfproto ipv6 iifname %q accept", i.Name)
			n.line("    meta nfproto ipv6 oifname %q ip6 saddr %s accept", i.Name, model.Str(model.TunnelOf(i).Remote))
			n.line("    meta nfproto ipv6 oifname %q drop", i.Name)
		}
	}
}

// translatedNat gives translated traffic an address of the firewall, unless a
// rule of the user already chose one.
func (n *nft) translatedNat(zones map[string]api.Zone) {
	if z, ok := zones[Nat64Zone(n.c)]; ok {
		n.line("    iifname %q oifname %s meta nfproto ipv4 masquerade", model.Nat64Interface, quoted(n.outOf(z.Interfaces)))
	}
}

// dns64Redirect sends the questions of devices without IPv4 to the service
// that adds IPv6 addresses to the answers.
func dns64Redirect(c model.Config) []string {
	ports := model.Ipv6Only(c)
	if len(ports) == 0 {
		return nil
	}
	local := "fib daddr type local "
	if model.DnsFiltering(c) && model.Bool(c.DnsFilter.Intercept) {
		local = "" // also questions to other servers
	}
	return []string{fmt.Sprintf("iifname %s %smeta l4proto { tcp, udp } th dport 53 redirect to :%d", quoted(ports), local, Dns64Port)}
}

func dns64Input(c model.Config) []string {
	ports := model.Ipv6Only(c)
	if len(ports) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("iifname %s ct status dnat meta l4proto { tcp, udp } th dport %d ct original proto-dst 53 accept", quoted(ports), Dns64Port)}
}

// dns64Filter asks the DNS filter for devices without IPv4, while it works.
func (n *nft) dns64Filter() {
	if len(model.Ipv6Only(n.c)) == 0 || !model.DnsFiltering(n.c) {
		return
	}
	n.line("  chain dns64_filter {")
	n.line("    type nat hook output priority -100; policy accept;")
	n.line("    ip saddr %s meta l4proto { tcp, udp } th dport @%s redirect to :%d", dns64Sender, dnsFilterSet, DnsFilterPort)
	n.line("  }")
}

// dnsPorts are the ports that questions to port 53 of the firewall end up at.
func dnsPorts(c model.Config) []int {
	var out []int
	if model.DnsFiltering(c) {
		out = append(out, DnsFilterPort)
	}
	if len(model.Ipv6Only(c)) > 0 {
		out = append(out, Dns64Port)
	}
	return out
}

// dhcp6 writes how devices on i get their IPv6 address and DNS server.
func dhcp6(c model.Config, i string, dns []string) string {
	var b strings.Builder
	tag := "if6-" + i
	d := api.DhcpServer{}
	if n := slices.IndexFunc(c.Dhcp, func(d api.DhcpServer) bool { return d.Interface == i }); n >= 0 {
		d = c.Dhcp[n]
	}
	if model.AssignsIPv6(d) {
		choose := ""
		if *d.Ipv6 == api.DhcpServerIpv6Both {
			choose = "slaac,"
		}
		fmt.Fprintf(&b, "dhcp-range=set:%s,::1000,::ffff,constructor:%s,%s64,%dm\n", tag, i, choose, leaseMinutes(d))
	} else {
		// With names, so devices that also use DHCP are found by IPv6 as well.
		fmt.Fprintf(&b, "dhcp-range=set:%s,::,constructor:%s,ra-stateless,ra-names\n", tag, i)
	}
	n := model.NetworkOfDhcp(c, d)
	v4, v6 := n.Hands(model.List(d.DnsServers))
	switch {
	case len(v6) > 0:
		fmt.Fprintf(&b, "dhcp-option=tag:%s,option6:dns-server,%s\n", tag, strings.Join(v6, ","))
	case len(v4) > 0 || !slices.Contains(dns, i):
		// Devices prefer a DNS server with an IPv6 address, so it must not
		// lead them around the servers chosen for IPv4.
		fmt.Fprintf(&b, "dhcp-option=tag:%s,option6:dns-server\n", tag)
	}
	if l := model.List(d.NtpServers); len(l) > 0 {
		if _, v6 := n.Hands(l); len(v6) > 0 {
			fmt.Fprintf(&b, "dhcp-option=tag:%[1]s,option6:sntp-server,%[2]s\ndhcp-option=tag:%[1]s,option6:ntp-server,%[2]s\n", tag, strings.Join(v6, ","))
		}
	} else if slices.Contains(AccessPorts(c, api.ZoneAccessNtp), i) && !model.HasDhcpOption6(d.Options, 31) {
		// The address stands for that of the interface.
		fmt.Fprintf(&b, "dhcp-option=tag:%s,option6:sntp-server,[::]\n", tag)
	}
	if s := model.Str(d.Domain); s != "" && !model.HasDhcpOption6(d.Options, 24) {
		fmt.Fprintf(&b, "dhcp-option=tag:%s,option6:domain-search,%s\n", tag, strings.TrimSuffix(s, "."))
	}
	b.WriteString(optionLines(n, tag, d.Options, true))
	return b.String()
}

func leaseMinutes(d api.DhcpServer) int {
	if d.LeaseMinutes != nil {
		return *d.LeaseMinutes
	}
	return 720
}
