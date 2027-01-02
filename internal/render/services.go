package render

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// Where the generated files go. Files that are no longer generated are removed:
// everything in GeneratedDir, and in NetworkDir and PeerDir what has our prefix.
const (
	NetworkDir   = "/etc/systemd/network"
	PeerDir      = "/etc/ppp/peers"
	FilePrefix   = "10-kvguard-"
	PeerPrefix   = "kvguard-"
	GeneratedDir = "/etc/kvguard/generated"
	DnsmasqFile  = GeneratedDir + "/dnsmasq.conf"
	LeaseFile    = "/var/lib/kvguard/dhcp.leases"
	// DhcpHostsFile has the devices with an address of their own.
	DhcpHostsFile = GeneratedDir + "/dhcp-hosts"
	// DnsHostsFile has the names of the configuration and the address plan.
	DnsHostsFile = GeneratedDir + "/dns-hosts"
)

// Dnsmasq is the DHCP and DNS server.
var Dnsmasq = Unit{Name: "kvguard-dnsmasq.service", Files: []string{DnsmasqFile}, Check: []string{"dnsmasq", "--test", "-C"},
	Reread: map[string]string{DhcpHostsFile: "dhcp-host=", DnsHostsFile: ""}, Answers: netip.MustParseAddrPort("127.0.0.1:53"), Dhcp: true}

// File is a generated file.
type File struct {
	Content string
	Mode    fs.FileMode
	// Group may read the file as well, for a service that does not run as root.
	Group string
}

// Unit is a systemd unit and the generated files it reads.
type Unit struct {
	Name  string
	Files []string
	// Check is a command that judges the first file before a commit. The path
	// of a copy is appended. Without it only our own checks apply.
	Check []string
	// Reload lets the unit read a changed file without a restart.
	Reload bool
	// Reread are more files that it reads. When only they change it reloads,
	// which interrupts nothing. With a prefix, each line means the same as one in
	// the first file that starts with it, and is checked as that.
	Reread map[string]string
	// Answers is where the unit answers DNS. Questions, and with Dhcp also
	// requests for an address, wait while it restarts.
	Answers netip.AddrPort
	Dhcp    bool
	// First units start before the rules that need them. Otherwise the rules
	// would decide without them until everything else is in force.
	First bool
	// Interface is what the unit works for. In a cluster, only the member that
	// serves this interface runs it.
	Interface string
	// Leader units run only on the member of a cluster that has the first share.
	Leader bool
	// Optional units run a module that reports its own state. Nothing waits
	// for one to start or stop, and when it cannot, the rest of the
	// configuration stays in force.
	Optional bool
}

// Rendered is everything needed to put a configuration in force.
type Rendered struct {
	Ruleset func(fastPath []string) string
	Ports   []string // ports that may use the fast path
	// Physical are all physical ports.
	Physical []string
	Files    map[string]File
	PPPoE    []string // PPPoE interface names
	// PPPoEPorts are the physical ports that carry PPPoE, also through a VLAN.
	PPPoEPorts map[string]bool
	// Units run while the configuration needs them, and restart when one of
	// their files changes. A unit that is no longer listed is stopped.
	Units    []Unit
	VPN      VPN
	Hostname string
	Timezone string // never empty
	Keyboard string // empty leaves it as it is
	// Steering is part of the rules. The caller fills it in.
	Steering *Steering
	// Guests are the guest devices that signed in, which the caller fills in too.
	Guests *[]SignedIn
	// Quarantine has the devices that are cut off, which the caller fills in too.
	Quarantine *[]Isolated
}

// Render produces the files and rules for c.
func Render(c model.Config, contents objects.Contents) Rendered {
	c = model.WithProxy(model.WithOverlay(c))
	steer, guests, isolated := &Steering{}, &[]SignedIn{}, &[]Isolated{}
	r := Rendered{
		Ruleset:    func(fp []string) string { return ruleset(c, contents, *steer, *guests, *isolated, fp) },
		Steering:   steer,
		Guests:     guests,
		Quarantine: isolated,
		Ports:      FastPathPorts(c),
		Files:      map[string]File{},
		Hostname:   c.System.Hostname,
		Timezone:   model.Location(c).String(),

		PPPoEPorts: map[string]bool{},
	}
	if k := c.System.Keyboard; k != nil {
		r.Keyboard = string(*k)
	}
	parents := map[string]string{}
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeVlan {
			parents[i.Name] = model.Str(i.Parent)
		}
	}
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeEthernet {
			r.Physical = append(r.Physical, i.Name)
		}
	}
	networkd(&r, c, contents)
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypePppoe {
			port := model.Str(i.Parent)
			if p, ok := parents[port]; ok {
				port = p
			}
			r.PPPoEPorts[port] = true
			peer := PeerDir + "/" + PeerPrefix + i.Name
			r.Files[peer] = File{Content: pppoe(i, c), Mode: 0o600}
			r.Units = append(r.Units, Unit{Name: "kvguard-pppoe@" + i.Name + ".service", Files: []string{peer}, Interface: i.Name})
		}
	}
	r.Files[DnsmasqFile] = File{Content: dnsmasq(c), Mode: 0o644}
	r.Files[DhcpHostsFile] = File{Content: dhcpHosts(c), Mode: 0o644}
	r.Files[DnsHostsFile] = File{Content: dnsHosts(c), Mode: 0o644}
	r.Units = append(r.Units, Dnsmasq)
	for _, f := range features {
		f(&r, c, contents)
	}
	// What works for an interface that is off has nothing to do.
	for _, i := range c.Interfaces {
		if model.InterfaceOff(c, i.Name) {
			r.Without(i.Name)
			r.Units = slices.DeleteFunc(r.Units, func(u Unit) bool { return u.Interface == i.Name })
		}
	}
	return r
}

const header = "# Written by kvguardd. Changes made here are lost.\n"

func networkd(r *Rendered, c model.Config, contents objects.Contents) {
	bridgeOf := map[string]string{}
	bondOf := map[string]string{}
	prefixes := model.PrefixIDs(c)
	vlansOn := map[string][]string{}
	for _, i := range c.Interfaces {
		for _, m := range model.List(i.Members) {
			if i.Type == api.InterfaceTypeBond {
				bondOf[m] = i.Name
			} else {
				bridgeOf[m] = i.Name
			}
		}
		if i.Type == api.InterfaceTypeVlan {
			vlansOn[model.Str(i.Parent)] = append(vlansOn[model.Str(i.Parent)], i.Name)
		}
	}
	routes := routesByInterface(c, contents)
	// The failover service places addresses and routes in a cluster.
	clustered := model.Clustered(c)
	vrfOf := model.VrfOf(c)
	ways, mtus := wayRoutes(c), model.MTUs(c)
	for _, i := range c.Interfaces {
		base := NetworkDir + "/" + FilePrefix + i.Name
		if i.Type == api.InterfaceTypePppoe {
			// pppd owns it and sets its addresses. Only policy routes are added.
			if w := ways[i.Name]; w != "" {
				r.Files[base+".network"] = File{Content: header + "[Match]\nName=" + i.Name +
					"\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\nLLDP=no\nKeepConfiguration=yes\n" + w, Mode: 0o644}
			}
			continue
		}
		if i.Type == api.InterfaceTypeMobile {
			// kvguardd gets its address from the modem.
			mtu := ""
			if i.Mtu != nil {
				mtu = fmt.Sprintf("MTUBytes=%d\n", *i.Mtu)
			}
			r.Files[base+".network"] = File{Content: header + "[Match]\nName=" + i.Name +
				"\n\n[Link]\nRequiredForOnline=no\nActivationPolicy=manual\n" + mtu +
				"\n[Network]\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\nLLDP=no\nKeepConfiguration=yes\n" + ways[i.Name], Mode: 0o644}
			continue
		}
		if model.IsTunnel(i.Type) {
			if model.EvpnRoutes(c, i) == "" { // else a bridge, see evpn.go
				r.Files[base+".netdev"] = File{Content: tunnel(i), Mode: 0o644}
			}
		}
		if i.Type == api.InterfaceTypeVlan || i.Type == api.InterfaceTypeBridge || i.Type == api.InterfaceTypeBond {
			dev := fmt.Sprintf("%s[NetDev]\nName=%s\nKind=%s\n", header, i.Name, i.Type)
			if i.Type == api.InterfaceTypeVlan {
				dev += fmt.Sprintf("\n[VLAN]\nId=%d\n", model.Int(i.VlanId))
			}
			if i.Type == api.InterfaceTypeBond {
				dev += bondOptions(i)
			}
			r.Files[base+".netdev"] = File{Content: dev, Mode: 0o644}
		}
		if i.Type == api.InterfaceTypeIpsec {
			dev := fmt.Sprintf("%s[NetDev]\nName=%s\nKind=xfrm\n\n[Xfrm]\nInterfaceId=%d\nIndependent=yes\n", header, i.Name, model.TunnelID(i.Name))
			r.Files[base+".netdev"] = File{Content: dev, Mode: 0o644}
		}
		if i.Type == api.InterfaceTypeTailscale || model.ByCarrier(i.Type) {
			// Without a file, networkd could apply one that is not ours.
			r.Files[base+".network"] = File{Content: header + "[Match]\nName=" + i.Name + "\n\n[Link]\nUnmanaged=yes\n", Mode: 0o644}
			continue
		}
		if model.InterfaceOff(c, i.Name) {
			r.Files[base+".network"] = File{Content: down(i.Name, bridgeOf[i.Name], bondOf[i.Name], vrfOf[i.Name], vlansOn[i.Name]), Mode: 0o644}
			continue
		}
		var b strings.Builder
		p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
		b.WriteString(header)
		p("[Match]\nName=%s\n", i.Name)
		p("[Link]\nRequiredForOnline=no")
		if model.Tunnel(i.Type) {
			p("MTUBytes=%d", TunnelMTU(c, i))
		} else if m := mtus[i.Name]; m > 0 {
			p("MTUBytes=%d", m)
		} else if m := tunnelMtu(c, i); m > 0 {
			p("MTUBytes=%d", m)
		}
		p("\n[Network]")
		// A client asks for an address again at each access point.
		if !model.WifiClient(i) {
			p("ConfigureWithoutCarrier=yes")
		}
		if model.Bool(i.Lldp) {
			p("LLDP=yes\nEmitLLDP=nearest-bridge")
		} else {
			p("LLDP=no")
		}
		learn, sections := learning(c, i)
		b.WriteString(learn)
		if model.IPv6Mode(i) == api.InterfaceIpv6ModeOff && i.Name != model.Str(model.Cluster(c).Link) || model.Tunnel(i.Type) {
			p("LinkLocalAddressing=no")
		} else {
			p("LinkLocalAddressing=ipv6")
		}
		if model.OpenvpnClientOf(i) {
			p("KeepConfiguration=yes") // kvguardd gives it the address that the server assigned
		}
		if !clustered {
			for _, a := range model.List(i.Addresses) {
				p("Address=%s", a)
			}
		}
		if br := bridgeOf[i.Name]; br != "" {
			p("Bridge=%s", br)
		}
		if bond := bondOf[i.Name]; bond != "" {
			p("Bond=%s", bond)
		}
		if v := vrfOf[i.Name]; v != "" {
			p("VRF=%s", v)
		}
		from := model.Str(i.PrefixFrom)
		if up, _ := model.FindInterface(c, from); up.Type == api.InterfaceTypeN6rd {
			from = "" // internal/carrier gives it the address
		}
		managed := relays6(c, i.Name)
		if managed {
			p("IPv6SendRA=yes")
		}
		if from != "" {
			p("DHCPPrefixDelegation=yes")
		}
		for _, v := range vlansOn[i.Name] {
			p("VLAN=%s", v)
		}
		b.WriteString(sections)
		if from != "" {
			// dnsmasq announces the network to the devices.
			p("\n[DHCPPrefixDelegation]\nUplinkInterface=%s\nSubnetId=0x%x\nToken=static:::1\nAnnounce=no", from, prefixes[i.Name])
		}
		if managed {
			// Tells devices to ask for an address. dnsmasq does so only for its own.
			p("\n[IPv6SendRA]\nManaged=yes\nOtherInformation=yes\nEmitDNS=no\nEmitDomains=no")
			for _, a := range model.List(i.Addresses) {
				if n, err := netip.ParsePrefix(a); err == nil && n.Addr().Is6() {
					p("\n[IPv6Prefix]\nPrefix=%s\nAddressAutoconfiguration=no", n.Masked())
				}
			}
		}
		for _, rt := range routes[i.Name] {
			if clustered {
				break
			}
			p("\n[Route]\nDestination=%s", rt.dst)
			if rt.gw.IsValid() {
				p("Gateway=%s", rt.gw)
			} else if src := tunnelSource(c, i, rt.dst); src != "" {
				p("PreferredSource=%s", src)
			}
			if rt.metric != nil {
				p("Metric=%d", *rt.metric)
			}
			if v := vrfOf[i.Name]; v != "" {
				p("Table=%d", model.VrfTable(v))
			}
		}
		b.WriteString(ways[i.Name])
		if model.IsEvpn(i) && bridgeOf[i.Name] != "" {
			b.WriteString(evpnPort)
		}
		r.Files[base+".network"] = File{Content: b.String(), Mode: 0o644}
	}
}

// down keeps an interface that is off down and without addresses. It stays in its bridge or
// bond, because networkd does not notice that a port left, and then never puts it back. The
// VLANs on it stay too, and are down with it.
func down(name, bridge, bond, vrf string, vlans []string) string {
	s := header + "[Match]\nName=" + name + "\n\n[Link]\nRequiredForOnline=no\nActivationPolicy=always-down\n" +
		"\n[Network]\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\nLLDP=no\n"
	for _, m := range [][2]string{{"Bridge", bridge}, {"Bond", bond}, {"VRF", vrf}} {
		if m[1] != "" {
			s += m[0] + "=" + m[1] + "\n"
		}
	}
	for _, v := range vlans {
		s += "VLAN=" + v + "\n"
	}
	return s
}

// backupMetric is added to the metric of a gateway that is not in use.
const backupMetric = 100_000

type route struct {
	dst    netip.Prefix
	gw     netip.Addr // not valid for a route into a tunnel
	metric *int
}

// routesByInterface expands routes to address objects into single networks.
func routesByInterface(c model.Config, contents objects.Contents) map[string][]route {
	out := map[string][]route{}
	for _, i := range c.Interfaces {
		if model.Tunnel(i.Type) {
			for _, d := range tunnelRoutes(c, i) {
				out[i.Name] = append(out[i.Name], route{dst: d})
			}
		}
	}
	for _, t := range model.RoutingTables(c) {
		for _, r := range t.Routes {
			through := model.Str(r.Interface)
			gw, err := netip.ParseAddr(r.Gateway)
			if err != nil && through == "" {
				continue
			}
			type hop struct {
				gw     netip.Addr
				metric *int
			}
			hops := []hop{{gw, r.Metric}}
			if b, err := netip.ParseAddr(model.Str(r.BackupGateway)); err == nil {
				// The route that is not in use stays, less preferred, so a monitor
				// bound to its interface can still see it come back.
				hops = append(hops, hop{b, model.Ptr(max(model.Int(r.Metric), 1) + backupMetric)})
			}
			dst := routeNetworks(r, contents)
			for n, h := range hops {
				dev := through
				if dev == "" || n > 0 {
					dev = model.GatewayInterfaceIn(c, t.Vrf, h.gw)
				}
				for _, d := range dst {
					out[dev] = append(out[dev], route{d, h.gw, h.metric})
				}
			}
		}
	}
	return out
}

// routeNetworks lists the networks a static route leads to.
func routeNetworks(r api.Route, contents objects.Contents) []netip.Prefix {
	if p, err := netip.ParsePrefix(r.Destination); err == nil {
		return []netip.Prefix{p}
	}
	gw, err := netip.ParseAddr(r.Gateway)
	if err != nil {
		// Into a tunnel, which takes both kinds.
		return append(model.PrefixesOf(contents, []string{r.Destination}, true), model.PrefixesOf(contents, []string{r.Destination}, false)...)
	}
	return model.PrefixesOf(contents, []string{r.Destination}, gw.Is4())
}

func pppQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func pppoe(i api.Interface, c model.Config) string {
	mtu := model.PppoeMTU
	if i.Mtu != nil {
		// Above 1492, pppd asks the provider for it (PPP-Max-Payload) and uses 1492
		// when there is no answer to that.
		mtu = min(*i.Mtu, 1500)
	}
	ipv6 := "+ipv6"
	if model.IPv6Mode(i) == api.InterfaceIpv6ModeOff {
		ipv6 = "noipv6"
	}
	lines := []string{
		"plugin pppoe.so",
		"nic-" + model.Str(i.Parent),
		"ifname " + i.Name,
		"user " + pppQuote(model.Str(i.Username)),
		"password " + pppQuote(model.Str(i.Password)),
		"hide-password",
		"noauth",
		"noipdefault",
		"defaultroute",
		ipv6,
		fmt.Sprintf("mtu %d", mtu),
		fmt.Sprintf("mru %d", mtu),
		"noaccomp",
		"nopcomp",
		"persist",
		"maxfail 0",
		"holdoff 5",
		"lcp-echo-interval 10",
		"lcp-echo-failure 3",
	}
	if pppoeManaged(i) {
		lines = append(lines, "defaultroute6")
	}
	return header + strings.Join(lines, "\n") + "\n"
}

// AccessPorts lists the interfaces of all zones with access to service.
func AccessPorts(c model.Config, service api.ZoneAccess) []string {
	var out []string
	for _, z := range c.Zones {
		if z.Access != nil && slices.Contains(*z.Access, service) {
			out = append(out, z.Interfaces...)
		}
	}
	return out
}

func dnsmasq(c model.Config) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	b.WriteString(header)
	p("bind-dynamic\nno-hosts\nno-resolv\nbogus-priv\ndomain-needed\nstop-dns-rebind\nrebind-localhost-ok\ncache-size=10000")
	p("interface=lo")
	dns, guests := AccessPorts(c, api.ZoneAccessDns), model.GuestInterfaces(c)
	var dhcp []string
	for _, d := range c.Dhcp {
		dhcp = append(dhcp, d.Interface)
	}
	announce := announced(c)
	relays := relayed(c)
	all := slices.Concat(dns, dhcp, announce, relays)
	slices.Sort(all)
	for _, i := range slices.Compact(all) {
		p("interface=%s", i)
		if !slices.Contains(dhcp, i) && !slices.Contains(announce, i) && !slices.Contains(relays, i) {
			p("no-dhcp-interface=%s", i)
		}
	}
	b.WriteString(forwarding(c))
	domain := strings.TrimSuffix(model.Str(c.Dns.Domain), ".")
	if domain != "" {
		p("domain=%s\nlocal=/%s/\nexpand-hosts\nrebind-domain-ok=/%s/", domain, domain, domain)
	}
	p("addn-hosts=%s", DnsHostsFile)
	for _, h := range model.List(c.Dns.Hosts) {
		if names := strings.TrimSuffix(h.Name, "."); strings.HasPrefix(names, "*.") {
			p("address=/%s/%s", names, h.Address)
			if v6 := model.Str(h.Ipv6); v6 != "" {
				p("address=/%s/%s", names, v6)
			}
			p("local=/%s/", names) // or others are asked for the kinds of address that are not here
		}
	}
	if model.DnsFiltering(c) {
		p("host-record=%s,127.0.0.1", DnsFilterProbe)
		p("servers-file=%s/%s", DnsFilterDir, DnsStoppedName)
	}
	b.WriteString(guestHost(c))
	b.WriteString(relaying(c))
	if len(c.Dhcp) > 0 {
		p("dhcp-authoritative\ndhcp-leasefile=%s", LeaseFile)
	}
	p("dhcp-hostsfile=%s", DhcpHostsFile)
	sizes := model.MTUs(c)
	for _, d := range c.Dhcp {
		start, _ := netip.ParseAddr(d.Start)
		idx := slices.IndexFunc(c.Interfaces, func(i api.Interface) bool { return i.Name == d.Interface })
		if idx < 0 {
			continue
		}
		pre, ok := model.DHCPNetwork(c.Interfaces[idx], start)
		if !ok {
			continue
		}
		lease := leaseMinutes(d)
		tag := "if-" + d.Interface
		p("dhcp-range=set:%s,%s,%s,%s,%dm", tag, d.Start, d.End, netmask(pre), lease)
		if !hasOption(d, "3") {
			p("dhcp-option=tag:%s,option:router,%s", tag, pre.Addr())
		}
		if l, _ := model.ByFamily(model.List(d.DnsServers)); len(l) > 0 {
			p("dhcp-option=tag:%s,option:dns-server,%s", tag, strings.Join(l, ","))
		} else if slices.Contains(dns, d.Interface) {
			p("dhcp-option=tag:%s,option:dns-server,%s", tag, pre.Addr())
		} else {
			p("dhcp-option=tag:%s,option:dns-server", tag)
		}
		if m := sizes[d.Interface]; m > 0 && m != 1500 && (c.Interfaces[idx].Mtu != nil || c.Interfaces[idx].Type == api.InterfaceTypeVlan) && !hasOption(d, "26") {
			p("dhcp-option=tag:%s,option:mtu,%d", tag, m)
		}
		if slices.Contains(AccessPorts(c, api.ZoneAccessNtp), d.Interface) && !hasOption(d, "42") {
			p("dhcp-option=tag:%s,option:ntp-server,%s", tag, pre.Addr())
		}
		if slices.Contains(model.Ipv6Only(c), d.Interface) && !hasOption(d, "108") {
			// Devices that can do without IPv4 leave it off for half an hour.
			p("dhcp-option=tag:%s,108,00:00:07:08", tag)
		}
		if u := GuestURL(c); u != "" && slices.Contains(guests, d.Interface) && !hasOption(d, "114") {
			p("dhcp-option=tag:%s,114,%s/api", tag, u)
		}
		if u := ProxyScript(c, d.Interface, pre.Addr()); u != "" && !hasOption(d, "252") {
			p("dhcp-option=tag:%s,252,%s", tag, u)
		}
		for _, o := range model.List(d.Options) {
			kind := "dhcp-option"
			if model.Bool(o.Always) {
				kind = "dhcp-option-force"
			}
			p("%s=%s", kind, strings.TrimSuffix(fmt.Sprintf("tag:%s,%s,%s", tag, o.Code, strings.TrimSpace(o.Value)), ","))
		}
	}
	b.WriteString(announcements(c, announce, dns))
	return b.String()
}

// dnsHosts is apart from the rest of the settings for the same reason as
// dhcpHosts: what gets an address in the plan also gets a name.
func dnsHosts(c model.Config) string {
	var b strings.Builder
	b.WriteString(header)
	domain := strings.TrimSuffix(model.Str(c.Dns.Domain), ".")
	for _, h := range model.List(c.Dns.Hosts) {
		names := strings.TrimSuffix(h.Name, ".")
		if strings.HasPrefix(names, "*.") {
			continue // only the main file can have these
		}
		if domain != "" && !strings.Contains(names, ".") {
			names += "." + domain + " " + names
		}
		for _, a := range []string{h.Address, model.Str(h.Ipv6)} {
			if a != "" {
				fmt.Fprintf(&b, "%s %s\n", a, names)
			}
		}
	}
	return b.String()
}

// dhcpHosts is apart from the rest of the settings, because a new machine or
// reservation must not restart the DNS server.
func dhcpHosts(c model.Config) string {
	var b strings.Builder
	b.WriteString(header)
	// A virtual machine gets its address from Kubernetes, which asks on the same cable.
	// The first answer would win.
	for _, x := range model.Machines(c) {
		fmt.Fprintf(&b, "%s,ignore\n", model.MachineAddress(x))
	}
	for _, d := range c.Dhcp {
		for _, r := range model.List(d.Reservations) {
			who := []string{strings.ToLower(strings.ReplaceAll(r.Mac, "-", ":"))}
			if r.Address != "" {
				who = append(who, r.Address)
			}
			if h := model.Str(r.HostPart); h != "" {
				who = append(who, "["+h+"]")
			}
			fmt.Fprintf(&b, "%s,%s\n", strings.Join(who, ","), r.Name)
		}
	}
	return b.String()
}

func netmask(p netip.Prefix) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ^uint32(0)<<(32-p.Bits()))
	return netip.AddrFrom4(b)
}
