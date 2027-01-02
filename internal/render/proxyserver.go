package render

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/forward"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

const (
	ForwardUnit   = "kvguard-forward.service"
	ForwardFile   = GeneratedDir + "/forward.json"
	ForwardSocket = "/run/kvguard-forward/control.sock"
)

func init() {
	features = append(features, proxyServer)
	inputRules = append(inputRules, proxyServerInput)
	dstnatRules = append(dstnatRules, proxyServerRedirect)
	objectUsers = append(objectUsers, func(c model.Config) []string {
		if p, on := model.ProxyServer(c); on {
			return model.List(p.Sources)
		}
		return nil
	})
}

// proxyLocal is where the proxy waits for a protocol from the zone with this
// number.
func proxyLocal(zone int, k api.ProxyProtocol) int {
	return model.ProxyPorts + zone*len(model.ProxyProtocols) + slices.Index(model.ProxyProtocols, k)
}

// proxyServer runs the proxy for devices while the configuration asks for it.
func proxyServer(r *Rendered, c model.Config, _ objects.Contents) {
	p, on := model.ProxyServer(c)
	if !on {
		return
	}
	s := forward.Settings{DataPorts: [2]int{model.ProxyDataFrom, model.ProxyDataTo}, Announce: model.Bool(p.Announce), SignIn: model.Bool(p.SignIn),
		ReadOnly: model.Bool(p.FtpReadOnly), Sites: model.List(p.BlockSites), Files: model.List(p.BlockFiles),
		FileTypes: model.Extensions(c, model.List(p.BlockFileTypes)), BlockApps: model.List(p.BlockApps)}
	if len(s.BlockApps) > 0 {
		s.Apps = model.OwnApps(c)
	}
	for _, f := range websites.Filters(c) {
		if f.Name == model.Str(p.WebFilter) {
			s.WebFilter = &f
		}
	}
	for i, z := range model.ProxyZones(c) {
		x := forward.ZoneSettings{Name: z.Name, Interface: model.ProxyInterface(z.Name), DNS: z.Access != nil && slices.Contains(*z.Access, api.ZoneAccessDns)}
		for k, to := range map[api.ProxyProtocol]*int{api.ProxyProtocolHttp: &x.Web, api.ProxyProtocolSocks: &x.Socks, api.ProxyProtocolFtp: &x.FTP} {
			if slices.Contains(model.List(p.Protocols), k) {
				*to = proxyLocal(i, k)
			}
		}
		s.Zones = append(s.Zones, x)
	}
	s.WebPort = *p.HttpPort
	b, _ := json.MarshalIndent(s, "", "  ")
	r.Files[ForwardFile] = File{Content: string(b) + "\n", Mode: 0o644}
	r.Units = append(r.Units, Unit{Name: ForwardUnit, Files: []string{ForwardFile}, Reload: true})
}

// ProxyScript is the address of the script that tells devices on an interface
// where the proxy is, or nothing.
func ProxyScript(c model.Config, iface string, here netip.Addr) string {
	p, on := model.ProxyServer(c)
	if !on || !model.Bool(p.Announce) || !slices.Contains(model.List(p.Protocols), api.ProxyProtocolHttp) ||
		!slices.ContainsFunc(model.ProxyZones(c), func(z api.Zone) bool { return slices.Contains(z.Interfaces, iface) }) {
		return ""
	}
	return "http://" + net.JoinHostPort(here.String(), strconv.Itoa(*p.HttpPort)) + "/wpad.dat"
}

// proxyInterfaces lists where connections of the proxy enter the firewall.
func proxyInterfaces(c model.Config) []string {
	if _, on := model.ProxyServer(c); !on {
		return nil
	}
	var out []string
	for _, z := range model.ProxyZones(c) {
		out = append(out, model.ProxyInterface(z.Name))
	}
	return out
}

// proxyServerRedirect sends devices to the proxy. Each zone has a port of its
// own there.
func proxyServerRedirect(c model.Config) []string {
	p, on := model.ProxyServer(c)
	if !on {
		return nil
	}
	sources := []string{""}
	if l := model.List(p.Sources); len(l) > 0 {
		sources = nil
		for _, o := range l {
			sources = append(sources, "ip saddr @"+setName(true, o)+" ", "ip6 saddr @"+setName(false, o)+" ")
		}
	}
	var out []string
	for i, z := range model.ProxyZones(c) {
		for _, k := range model.List(p.Protocols) {
			for _, s := range sources {
				out = append(out, fmt.Sprintf("iifname %s fib daddr type local %stcp dport %d redirect to :%d", quoted(model.WithoutProxy(z.Interfaces)), s, model.ProxyPort(p, k), proxyLocal(i, k)))
			}
		}
	}
	return out
}

func proxyServerInput(c model.Config) []string {
	p, on := model.ProxyServer(c)
	if !on {
		return nil
	}
	var out []string
	for i, z := range model.ProxyZones(c) {
		var ports []string
		for _, k := range model.List(p.Protocols) {
			ports = append(ports, strconv.Itoa(proxyLocal(i, k)))
		}
		from := "iifname " + quoted(model.WithoutProxy(z.Interfaces)) + " "
		out = append(out, fmt.Sprintf("%sct status dnat tcp dport { %s } accept", from, strings.Join(ports, ", ")))
		if slices.Contains(model.List(p.Protocols), api.ProxyProtocolFtp) {
			// Files of FTP. The proxy waits there only for the device that wants one.
			out = append(out, fmt.Sprintf("%stcp dport %d-%d accept", from, model.ProxyDataFrom, model.ProxyDataTo))
		}
	}
	return out
}

// notProxied keeps connections of the proxy out of the flow table, which would
// send the answers to the device instead of the proxy.
func notProxied(c model.Config) string {
	if len(proxyInterfaces(c)) == 0 {
		return ""
	}
	return fmt.Sprintf("ct original zone != %d ", forward.Zone)
}

// proxied writes the chains for connections that the proxy makes for devices.
// They have the address of the device, which can have the same connection
// itself, so those of the proxy count in a zone. Their answers look as if they
// were for the device and have to go to the proxy.
func (n *nft) proxied() {
	ports := quoted(proxyInterfaces(n.c))
	if ports == "{  }" {
		return
	}
	p, _ := model.ProxyServer(n.c)
	n.line(`  ct helper proxy_ftp { type "ftp" protocol tcp; }`)
	n.line("  chain proxy_zone {")
	n.line("    type filter hook prerouting priority raw; policy accept;")
	n.line("    iifname %s ct original zone set %d", ports, forward.Zone)
	n.line("  }")
	n.line("  chain proxy_new {")
	// After the tagging rules, which are about the same zone.
	n.line("    type filter hook prerouting priority mangle - 4; policy accept;")
	n.line("    iifname != %s accept", ports)
	// The port for a file belongs to the connection that asked for it.
	n.line(`    ct state new ct direction original tcp dport 21 ct helper set "proxy_ftp"`)
	if t := setTag(n.c, p.Tag); t != "" {
		n.line("    ct state new ct direction original %saccept", t)
	}
	n.line("  }")
	back := fmt.Sprintf("ct original zone %d ct direction reply meta mark set meta mark and %#x or %#x", forward.Zone, ^uint32(forward.MarkMask), forward.Mark)
	n.line("  chain proxy_back {")
	// After the way of answers is chosen, because this one is stronger.
	n.line("    type filter hook prerouting priority mangle + 6; policy accept;")
	n.line("    %s", back)
	n.line("  }")
	n.line("  chain proxy_back_here {")
	n.line("    type route hook output priority mangle + 6; policy accept;")
	n.line("    %s", back)
	n.line("  }")
}
