package render

import (
	"fmt"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

func bondOptions(i api.Interface) string {
	if i.BondMode != nil && *i.BondMode == api.InterfaceBondModeActiveBackup {
		return "\n[Bond]\nMode=active-backup\nMIIMonitorSec=100ms\n"
	}
	return "\n[Bond]\nMode=802.3ad\nMIIMonitorSec=100ms\nLACPTransmitRate=fast\nTransmitHashPolicy=layer3+4\n"
}

// learning returns the lines for [Network] with which networkd gets addresses,
// and the sections that go with them. Only IPv4 comes with dhcp4.
func learning(c model.Config, i api.Interface) (network, sections string) {
	dhcp4 := i.Mode == api.InterfaceModeDhcp
	m := model.IPv6Mode(i)
	dhcp6, ra := model.AsksDHCPv6(i), model.LearnsIPv6(i) || i.RequestPrefix != nil
	dhcp := map[[2]bool]string{{true, true}: "yes", {true, false}: "ipv4", {false, true}: "ipv6", {false, false}: "no"}[[2]bool{dhcp4, dhcp6}]
	network = fmt.Sprintf("DHCP=%s\nIPv6AcceptRA=%s\n", dhcp, map[bool]string{true: "yes", false: "no"}[ra])
	// The firewall uses its own DNS and NTP settings.
	const own = "UseDNS=no\nUseNTP=no\nUseHostname=no\nUseDomains=no\n"
	if dhcp4 {
		sections += "\n[DHCPv4]\n" + own
	}
	if dhcp6 {
		sections += "\n[DHCPv6]\n" + own + prefixRequest(i)
		if m == api.InterfaceIpv6ModeDhcpv6 && i.RequestPrefix == nil {
			sections += "WithoutRA=solicit\n"
		}
		if m == api.InterfaceIpv6ModeSlaac || m == api.InterfaceIpv6ModeStatic {
			sections += "UseAddress=no\n"
		}
	}
	if ra {
		// Any device on that network can announce routes to other networks. They don't count.
		sections += "\n[IPv6AcceptRA]\nUseDNS=no\nUseDomains=no\nUseRoutePrefix=no\n"
		switch {
		case m == api.InterfaceIpv6ModeDhcpv6:
			sections += "UseAutonomousPrefix=no\nDHCPv6Client=always\n"
		case m == api.InterfaceIpv6ModeStatic:
			sections += "UseAutonomousPrefix=no\n"
		case m == api.InterfaceIpv6ModeSlaac && !dhcp6:
			sections += "DHCPv6Client=no\n"
		}
		// pppd makes the default routes of PPPoE. A static one wins elsewhere.
		fixed := slices.ContainsFunc(c.Routes, func(r api.Route) bool { return r.Destination == "::/0" })
		if i.Type == api.InterfaceTypePppoe || fixed && (!dhcp4 || model.SetsIPv6(i)) {
			sections += "UseGateway=no\n"
		}
	}
	return network, sections
}

// prefixRequest asks for an IPv6 prefix, below the heading [DHCPv6]. Many
// providers send no router advertisement that would start DHCPv6 by itself.
func prefixRequest(i api.Interface) string {
	if i.RequestPrefix == nil {
		return ""
	}
	return fmt.Sprintf("WithoutRA=solicit\nPrefixDelegationHint=::/%d\n", *i.RequestPrefix)
}

// pppoeManaged reports whether networkd looks after IPv6 of a PPPoE connection.
func pppoeManaged(i api.Interface) bool {
	return i.Type == api.InterfaceTypePppoe && (model.LearnsIPv6(i) || model.IPv6Mode(i) == api.InterfaceIpv6ModeStatic)
}

// pppoeNetwork lets networkd get the IPv6 address and prefix of a PPPoE
// connection. pppd keeps the IPv4 address and both default routes.
func pppoeNetwork(r *Rendered, c model.Config, _ objects.Contents) {
	ways := wayRoutes(c)
	for _, i := range c.Interfaces {
		if !pppoeManaged(i) {
			continue
		}
		network, sections := learning(c, i)
		for _, a := range model.List(i.Addresses) {
			network += "Address=" + a + "\n"
		}
		r.Files[NetworkDir+"/"+FilePrefix+i.Name+".network"] = File{Mode: 0o644, Content: header +
			"[Match]\nName=" + i.Name + "\n" +
			"\n[Link]\nRequiredForOnline=no\n" +
			"\n[Network]\nKeepConfiguration=yes\nLinkLocalAddressing=ipv6\nLLDP=no\n" + network + sections + ways[i.Name]}
	}
}

// prefixRules lets in the answers of DHCPv6 servers. Interfaces with
// the mode dhcp have this rule already.
func prefixRules(c model.Config) []string {
	var up []string
	for _, i := range c.Interfaces {
		if i.Mode != api.InterfaceModeDhcp && i.Type != api.InterfaceTypeMobile && model.AsksDHCPv6(i) {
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
		dhcp := slices.ContainsFunc(c.Dhcp, func(d api.DhcpServer) bool { return d.Interface == i.Name })
		addressed := slices.ContainsFunc(model.Containers(c), func(x api.Container) bool { return x.Interface == i.Name && model.Str(x.HostPart) != "" })
		if model.Str(i.PrefixFrom) != "" || model.HasIPv6Network(i) && (dhcp || addressed) {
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
		b.WriteString(dhcp6(c, i, dns))
	}
	return b.String()
}

// ActiveShaping lists the connections to shape.
func ActiveShaping(c model.Config) []api.Shaping {
	return slices.DeleteFunc(slices.Clone(model.List(c.Shaping)), func(s api.Shaping) bool { return model.Bool(s.Disabled) })
}
