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

const (
	unboundFile = GeneratedDir + "/unbound.conf"
	igmpFile    = GeneratedDir + "/igmpproxy.conf"
	unboundPort = 5335
)

// forwarding says which servers dnsmasq asks. With encryption, it asks only
// unbound on this machine, which never falls back to plain DNS.
func forwarding(c model.Config) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	if len(model.List(c.Dns.EncryptedForwarders)) == 0 {
		for _, f := range c.Dns.Forwarders {
			p("server=%s", f)
		}
	} else {
		p("server=127.0.0.1#%d", unboundPort)
		// Certificates cannot be checked before the time is right, and the
		// time servers must be found first.
		for _, s := range model.TimeServers(c) {
			if _, err := netip.ParseAddr(s); err == nil {
				continue
			}
			for _, f := range c.Dns.Forwarders {
				p("server=/%s/%s", strings.TrimSuffix(s, "."), f)
			}
		}
	}
	for _, d := range model.List(c.Dns.Domains) {
		n := strings.TrimSuffix(d.Name, ".")
		for _, s := range model.List(d.Servers) {
			p("server=/%s/%s", n, s)
		}
		p("rebind-domain-ok=/%s/", n) // inside servers answer with inside addresses
	}
	return b.String()
}

func encryptedDNS(r *Rendered, c model.Config, _ objects.Contents) {
	l := model.List(c.Dns.EncryptedForwarders)
	if len(l) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString(header)
	fmt.Fprintf(&b, `server:
  interface: 127.0.0.1
  port: %d
  do-daemonize: no
  username: ""
  chroot: ""
  directory: "/"
  pidfile: ""
  use-syslog: no
  logfile: ""
  do-not-query-localhost: yes
  module-config: "iterator"
  tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"
  prefetch: yes
  hide-identity: yes
  hide-version: yes
remote-control:
  control-enable: no
forward-zone:
  name: "."
  forward-tls-upstream: yes
`, unboundPort)
	for _, f := range l {
		for _, a := range model.List(f.Addresses) {
			fmt.Fprintf(&b, "  forward-addr: %s@853#%s\n", a, strings.TrimSuffix(f.Name, "."))
		}
	}
	r.Files[unboundFile] = File{Content: b.String(), Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: "kvguard-unbound.service", Files: []string{unboundFile}, Check: []string{"unbound-checkconf"},
		Answers: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), unboundPort)})
}

func hasOption(d api.DhcpServer, code string) bool {
	return slices.ContainsFunc(model.List(d.Options), func(o api.DhcpOption) bool { return o.Code == code })
}

func relayed(c model.Config) []string {
	var out []string
	for _, r := range model.List(c.DhcpRelay) {
		out = append(out, r.Interface)
	}
	return out
}

// relays6 reports whether a DHCPv6 server elsewhere serves the devices on name.
func relays6(c model.Config, name string) bool {
	return slices.ContainsFunc(model.List(c.DhcpRelay), func(r api.DhcpRelay) bool {
		_, v6 := model.ByFamily(model.List(r.Servers))
		return r.Interface == name && len(v6) > 0
	})
}

func relaying(c model.Config) string {
	var b strings.Builder
	for _, r := range model.List(c.DhcpRelay) {
		i, _ := model.FindInterface(c, r.Interface)
		for _, s := range model.List(r.Servers) {
			own := model.FirstIPv4(i)
			if !isV4(s) {
				own = model.FirstIPv6(i)
			}
			fmt.Fprintf(&b, "dhcp-relay=%s,%s\n", own, s)
		}
	}
	return b.String()
}

// relayRules lets in requests of devices, and answers of the servers wherever
// they are.
func relayRules(c model.Config) []string {
	ports := relayed(c)
	if len(ports) == 0 {
		return nil
	}
	var servers []string
	for _, r := range model.List(c.DhcpRelay) {
		servers = append(servers, model.List(r.Servers)...)
	}
	slices.Sort(servers)
	v4, v6 := model.ByFamily(slices.Compact(servers))
	var out []string
	if len(v4) > 0 {
		out = append(out, fmt.Sprintf("iifname %s udp dport 67 accept", quoted(ports)),
			fmt.Sprintf("ip saddr { %s } udp sport 67 udp dport 67 accept", strings.Join(v4, ", ")))
	}
	if len(v6) > 0 {
		// A server with several addresses can answer from another one.
		for n, s := range v6 {
			if a, err := netip.ParseAddr(s); err == nil {
				v6[n] = netip.PrefixFrom(a, 64).Masked().String()
			}
		}
		v6 = slices.Compact(v6)
		out = append(out, fmt.Sprintf("iifname %s ip6 saddr fe80::/10 udp dport 547 accept", quoted(ports)),
			fmt.Sprintf("ip6 saddr { %s } udp dport 547 accept", strings.Join(v6, ", ")))
	}
	return out
}

// TelevisionPorts returns the interfaces of the IGMP proxy, or nothing when it
// is not in use.
func TelevisionPorts(c model.Config) (up string, down []string) {
	if g := c.IgmpProxy; g != nil && model.Str(g.Upstream) != "" && len(model.List(g.Downstream)) > 0 {
		return *g.Upstream, model.List(g.Downstream)
	}
	return "", nil
}

func igmpProxy(r *Rendered, c model.Config, _ objects.Contents) {
	up, down := TelevisionPorts(c)
	if up == "" {
		return
	}
	var b strings.Builder
	b.WriteString(header)
	// The stations send from addresses outside the network of the interface.
	fmt.Fprintf(&b, "quickleave\nphyint %s upstream ratelimit 0 threshold 1\n  altnet 0.0.0.0/0\n", up)
	for _, i := range c.Interfaces {
		if slices.Contains(down, i.Name) {
			fmt.Fprintf(&b, "phyint %s downstream ratelimit 0 threshold 1\n", i.Name)
		} else if i.Name != up {
			fmt.Fprintf(&b, "phyint %s disabled\n", i.Name)
		}
	}
	r.Files[igmpFile] = File{Content: b.String(), Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: "kvguard-igmpproxy.service", Files: []string{igmpFile}, Interface: up})
}

// DiscoveryPorts returns the interfaces whose devices find each other.
func DiscoveryPorts(c model.Config) []string {
	if c.Mdns == nil || len(model.List(c.Mdns.Interfaces)) < 2 {
		return nil
	}
	return model.List(c.Mdns.Interfaces)
}

func multicastRules(c model.Config) []string {
	var out []string
	if up, down := TelevisionPorts(c); up != "" {
		out = append(out, fmt.Sprintf("iifname %s meta l4proto igmp accept", quoted(append([]string{up}, down...))))
		if model.Bool(c.IgmpProxy.Ipv6) {
			out = append(out, fmt.Sprintf("iifname %s icmpv6 type { mld-listener-report, mld-listener-done, mld2-listener-report } ip6 hoplimit 1 accept", quoted(down)))
		}
	}
	if l := quoted(DiscoveryPorts(c)); len(DiscoveryPorts(c)) > 0 {
		out = append(out,
			"iifname "+l+" ip daddr 224.0.0.251 udp dport 5353 accept",
			"iifname "+l+" ip6 daddr ff02::fb udp dport 5353 accept",
			"iifname "+l+" udp sport 5353 udp dport 5353 fib saddr . iif oif exists accept")
	}
	return out
}
