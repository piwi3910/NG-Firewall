package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

func bondOptions(i api.Interface) string {
	if i.BondMode != nil && *i.BondMode == api.InterfaceBondModeActiveBackup {
		return "\n[Bond]\nMode=active-backup\nMIIMonitorSec=100ms\n"
	}
	return "\n[Bond]\nMode=802.3ad\nMIIMonitorSec=100ms\nLACPTransmitRate=fast\nTransmitHashPolicy=layer3+4\n"
}

// prefixRequest asks for an IPv6 prefix, below the heading [DHCPv6]. Many
// providers send no router advertisement that would start DHCPv6 by itself.
func prefixRequest(i api.Interface) string {
	if i.RequestPrefix == nil {
		return ""
	}
	return fmt.Sprintf("WithoutRA=solicit\nPrefixDelegationHint=::/%d\n", *i.RequestPrefix)
}

// pppoeNetwork lets networkd ask for an IPv6 prefix on a PPPoE connection.
// pppd keeps the IPv4 address and both default routes.
func pppoeNetwork(r *Rendered, c model.Config, _ objects.Contents) {
	ways := wayRoutes(c)
	for _, i := range c.Interfaces {
		if i.Type != api.InterfaceTypePppoe || i.RequestPrefix == nil {
			continue
		}
		r.Files[NetworkDir+"/"+FilePrefix+i.Name+".network"] = File{Mode: 0o644, Content: header +
			"[Match]\nName=" + i.Name + "\n" +
			"\n[Link]\nRequiredForOnline=no\n" +
			"\n[Network]\nKeepConfiguration=yes\nLinkLocalAddressing=ipv6\nLLDP=no\nDHCP=ipv6\nIPv6AcceptRA=yes\n" +
			"\n[DHCPv6]\nUseDNS=no\nUseNTP=no\nUseHostname=no\nUseDomains=no\n" + prefixRequest(i) +
			"\n[IPv6AcceptRA]\nUseDNS=no\nUseDomains=no\nUseGateway=no\n" + ways[i.Name]}
	}
}

// prefixRules lets in the answers to a request for a prefix. Interfaces with
// the mode dhcp have this rule already.
func prefixRules(c model.Config) []string {
	var up []string
	for _, i := range c.Interfaces {
		if i.RequestPrefix != nil && i.Type == api.InterfaceTypePppoe {
			up = append(up, i.Name)
		}
	}
	var out []string
	if len(up) > 0 {
		out = append(out, fmt.Sprintf("iifname %s ip6 saddr fe80::/10 udp dport 546 udp sport 547 accept", quoted(up)))
	}
	if l := announced(c); len(l) > 0 {
		out = append(out, fmt.Sprintf("iifname %s ip6 saddr fe80::/10 udp dport 547 accept", quoted(l)))
	}
	return out
}

// announced lists the interfaces where devices learn an IPv6 network.
func announced(c model.Config) []string {
	var out []string
	for _, i := range c.Interfaces {
		fixed := slices.ContainsFunc(model.List(i.Addresses), func(a string) bool {
			p, err := netip.ParsePrefix(a)
			return err == nil && p.Addr().Is6() && p.Bits() == 64
		})
		dhcp := slices.ContainsFunc(c.Dhcp, func(d api.DhcpServer) bool { return d.Interface == i.Name })
		if model.Str(i.PrefixFrom) != "" || (fixed && dhcp) {
			out = append(out, i.Name)
		}
	}
	return out
}

func announcements(c model.Config, ports, dns []string) string {
	if len(ports) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("enable-ra\n")
	for _, i := range ports {
		tag := "if6-" + i
		fmt.Fprintf(&b, "dhcp-range=set:%s,::,constructor:%s,ra-stateless\n", tag, i)
		// Devices prefer a DNS server with an IPv6 address, so it must not
		// lead them around the servers chosen for IPv4.
		own := slices.ContainsFunc(c.Dhcp, func(d api.DhcpServer) bool { return d.Interface == i && len(model.List(d.DnsServers)) > 0 })
		if own || !slices.Contains(dns, i) {
			fmt.Fprintf(&b, "dhcp-option=tag:%s,option6:dns-server\n", tag)
		}
	}
	return b.String()
}

// ActiveShaping lists the connections to shape.
func ActiveShaping(c model.Config) []api.Shaping {
	return slices.DeleteFunc(slices.Clone(model.List(c.Shaping)), func(s api.Shaping) bool { return model.Bool(s.Disabled) })
}
