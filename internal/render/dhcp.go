package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// TftpDir has the files that the TFTP server gives to devices. dnsmasq reads it without
// the rights of root, so it is not in the directory of kvguardd, which nobody else may enter.
const TftpDir = "/var/lib/kvguard-tftp"

// optionLines writes options for devices with a tag. dnsmasq takes the last of several
// lines about one option that fit a device, so what is more exact comes later.
func optionLines(n model.DhcpNetwork, tag string, options *[]api.DhcpOption, six bool) string {
	var b strings.Builder
	for _, o := range model.List(options) {
		l, _ := n.Values(o) // the checks have reported mistakes
		for _, x := range l {
			if x.Six != six {
				continue
			}
			kind, code := "dhcp-option", fmt.Sprint(x.Code)
			if x.Force {
				kind += "-force"
			}
			if x.Six {
				code = "option6:" + code
			}
			b.WriteString(strings.TrimSuffix(fmt.Sprintf("%s=tag:%s,%s,%s", kind, tag, code, x.Value), ",") + "\n")
		}
	}
	return b.String()
}

// dhcpOptions writes what devices learn with their IPv4 address. answers says whether the
// firewall answers DNS there.
func dhcpOptions(c model.Config, d api.DhcpServer, pre netip.Prefix, answers bool) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	tag, n := "if-"+d.Interface, model.NetworkOfDhcp(c, d)
	has := func(code int) bool { return model.HasDhcpOption(d.Options, code) }
	if !has(3) {
		if n.Gateway.IsValid() {
			p("dhcp-option=tag:%s,option:router,%s", tag, n.Gateway)
		} else {
			p("dhcp-option=tag:%s,option:router", tag) // or dnsmasq names itself
		}
	}
	if l, _ := n.Hands(model.List(d.DnsServers)); len(l) > 0 {
		p("dhcp-option=tag:%s,option:dns-server,%s", tag, strings.Join(l, ","))
	} else if answers {
		p("dhcp-option=tag:%s,option:dns-server,%s", tag, pre.Addr())
	} else {
		p("dhcp-option=tag:%s,option:dns-server", tag)
	}
	if l, _ := n.Hands(model.List(d.NtpServers)); len(l) > 0 {
		p("dhcp-option=tag:%s,option:ntp-server,%s", tag, strings.Join(l, ","))
	} else if len(model.List(d.NtpServers)) == 0 && slices.Contains(AccessPorts(c, api.ZoneAccessNtp), d.Interface) && !has(42) {
		p("dhcp-option=tag:%s,option:ntp-server,%s", tag, pre.Addr())
	}
	if i, ok := model.FindInterface(c, d.Interface); ok && (i.Mtu != nil || i.Type == api.InterfaceTypeVlan) && !has(26) {
		if m := model.MTUs(c)[d.Interface]; m > 0 && m != 1500 {
			p("dhcp-option=tag:%s,option:mtu,%d", tag, m)
		}
	}
	if s := model.Str(d.Domain); s != "" {
		p(`dhcp-option=tag:%s,option:domain-name,"%s"`, tag, strings.TrimSuffix(s, "."))
	}
	if slices.Contains(model.Ipv6Only(c), d.Interface) && !has(108) {
		// Devices that can do without IPv4 leave it off for half an hour.
		p("dhcp-option=tag:%s,108,00:00:07:08", tag)
	}
	if u := GuestURL(c); u != "" && slices.Contains(model.GuestInterfaces(c), d.Interface) && !has(114) {
		p("dhcp-option=tag:%s,114,%s/api", tag, u)
	}
	if u := ProxyScript(c, d.Interface, pre.Addr()); u != "" && !has(252) {
		p("dhcp-option=tag:%s,252,%s", tag, u)
	}
	b.WriteString(optionLines(n, tag, d.Options, false))
	b.WriteString(networkBoot(d, tag, pre.Addr()))
	return b.String()
}

// networkBoot names the file for the firmware of each device. The numbers are those of
// IANA for the processor architecture in PXE and HTTP boot.
func networkBoot(d api.DhcpServer, tag string, own netip.Addr) string {
	if d.Boot == nil {
		return ""
	}
	var b strings.Builder
	server := model.Str(d.Boot.Server)
	if server == "" || server == model.ThisFirewall {
		server = own.String()
	}
	for _, x := range []struct {
		file *string
		firmware,
		more string
	}{
		{d.Boot.Bios, "bios", "tag:!boot-ipxe,"},
		{d.Boot.Uefi, "uefi", "tag:!boot-ipxe,"},
		{d.Boot.UefiArm64, "uefi-arm64", "tag:!boot-ipxe,"},
		{d.Boot.HttpUrl, "http", "tag:!boot-ipxe,"},
		{d.Boot.HttpUrlArm64, "http-arm64", "tag:!boot-ipxe,"},
		{d.Boot.Ipxe, "ipxe", ""},
	} {
		file := model.Str(x.file)
		if file == "" {
			continue
		}
		at := ",," + server
		if strings.Contains(file, "://") {
			at = ""
		}
		fmt.Fprintf(&b, "dhcp-boot=tag:%s,%stag:boot-%s,\"%s\"%s\n", tag, x.more, x.firmware, file, at)
		if strings.HasPrefix(x.firmware, "http") {
			// The firmware only takes offers that say they are for it.
			fmt.Fprintf(&b, "dhcp-option-force=tag:%s,tag:boot-%s,60,\"HTTPClient\"\n", tag, x.firmware)
		}
	}
	return b.String()
}

func deviceTag(d api.DhcpServer, r api.Reservation) string {
	return "device-" + d.Interface + "-" + r.Name
}

// deviceOptions writes what only one device gets, and how the firmware of devices is told apart.
// It comes after the options of the networks, so that it wins.
func deviceOptions(c model.Config) string {
	var b strings.Builder
	for _, d := range c.Dhcp {
		network := model.NetworkOfDhcp(c, d)
		for _, r := range model.List(d.Reservations) {
			n := network
			for _, o := range model.List(r.Options) {
				if model.HasDhcpOption(&[]api.DhcpOption{o}, 3) {
					n = n.Instead(o)
				}
			}
			for _, six := range []bool{false, true} {
				b.WriteString(optionLines(n, deviceTag(d, r), r.Options, six))
			}
		}
	}
	if slices.ContainsFunc(c.Dhcp, func(d api.DhcpServer) bool { return d.Boot != nil }) {
		for _, x := range []struct {
			firmware string
			code     int
		}{{"bios", 0}, {"uefi", 7}, {"uefi", 9}, {"uefi-arm64", 11}, {"http", 16}, {"http-arm64", 19}} {
			fmt.Fprintf(&b, "dhcp-match=set:boot-%s,option:client-arch,%d\n", x.firmware, x.code)
		}
		b.WriteString("dhcp-match=set:boot-ipxe,175\ndhcp-userclass=set:boot-ipxe,iPXE\n")
	}
	return b.String()
}

// tftp turns on the TFTP server of dnsmasq where devices are told to ask the firewall.
// It only reads.
func tftp(c model.Config) string {
	l := model.TftpInterfaces(c)
	if len(l) == 0 {
		return ""
	}
	return fmt.Sprintf("enable-tftp=%s\ntftp-root=%s\ntftp-no-fail\n", strings.Join(l, ","), TftpDir)
}

func tftpRules(c model.Config) []string {
	l := model.TftpInterfaces(c)
	if len(l) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("iifname %s udp dport 69 accept", quoted(l))}
}
