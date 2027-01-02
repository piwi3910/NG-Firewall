package model

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Local ports of the proxy for devices. Each zone has its own, one for each
// protocol, because the proxy has to know where somebody comes from. After
// them are those where clients of FTP fetch files.
const (
	ProxyPorts    = 28020
	maxProxyZones = 16
	ProxyDataFrom = 28070
	ProxyDataTo   = 28099
)

// ProxyProtocols lists what the proxy can answer to. The order gives the
// local ports.
var ProxyProtocols = []api.ProxyProtocol{api.ProxyProtocolHttp, api.ProxyProtocolSocks, api.ProxyProtocolFtp}

// ProxyServer returns the settings of the proxy for devices with every default
// filled in, and whether it runs.
func ProxyServer(c Config) (api.ProxyServer, bool) {
	var p api.ProxyServer
	if c.Proxy != nil {
		p = *c.Proxy
	}
	for to, v := range map[**int]int{&p.HttpPort: 3128, &p.SocksPort: 1080, &p.FtpPort: 2121} {
		if *to == nil {
			*to = &v
		}
	}
	if len(List(p.Protocols)) == 0 {
		p.Protocols = &ProxyProtocols
	}
	return p, Bool(p.Enabled) && len(ProxyZones(c)) > 0
}

// ProxyPort is where devices find a protocol.
func ProxyPort(p api.ProxyServer, k api.ProxyProtocol) int {
	return map[api.ProxyProtocol]int{api.ProxyProtocolHttp: *p.HttpPort, api.ProxyProtocolSocks: *p.SocksPort, api.ProxyProtocolFtp: *p.FtpPort}[k]
}

// ProxyZones lists the zones whose devices may use the proxy, and that have
// interfaces.
func ProxyZones(c Config) []api.Zone {
	var out []api.Zone
	for _, z := range c.Zones {
		if c.Proxy != nil && len(z.Interfaces) > 0 && slices.Contains(List(c.Proxy.From), z.Name) {
			out = append(out, z)
		}
	}
	return out[:min(len(out), maxProxyZones)]
}

const proxyPrefix = "proxy-"

// ProxyInterface is where connections enter the firewall that the proxy makes
// for devices in a zone. The proxy makes it.
func ProxyInterface(zone string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(zone))
	return fmt.Sprintf("%s%08x", proxyPrefix, h.Sum32())
}

// WithProxy puts these interfaces in their zones, so that everything about a
// zone counts for them as well.
func WithProxy(c Config) Config {
	if _, on := ProxyServer(c); !on {
		return c
	}
	c.Zones = slices.Clone(c.Zones)
	zones := ProxyZones(c)
	for i, z := range c.Zones {
		if slices.ContainsFunc(zones, func(o api.Zone) bool { return o.Name == z.Name }) {
			c.Zones[i].Interfaces = append(slices.Clone(z.Interfaces), ProxyInterface(z.Name))
		}
	}
	return c
}

// BeforeProxy returns the interface that a device is on, when in is where the
// proxy lets its connections in. It returns others as they are.
func BeforeProxy(c Config, in, source string) string {
	if !IsProxyInterface(in) {
		return in
	}
	for _, z := range ProxyZones(c) {
		if ProxyInterface(z.Name) != in {
			continue
		}
		if a, err := netip.ParseAddr(source); err == nil {
			if i := GatewayInterface(c, a); slices.Contains(z.Interfaces, i) {
				return i
			}
		}
		return z.Interfaces[0]
	}
	return in
}

// IsProxyInterface tells the interfaces of the proxy by their name.
func IsProxyInterface(i string) bool {
	return strings.HasPrefix(i, proxyPrefix) && len(i) == len(proxyPrefix)+8
}

// WithoutProxy returns the interfaces that devices are on.
func WithoutProxy(interfaces []string) []string {
	return slices.DeleteFunc(slices.Clone(interfaces), IsProxyInterface)
}

var (
	sitePathRE = regexp.MustCompile(`^/[!-~]*$`)
	fileEndRE  = regexp.MustCompile(`^[a-z0-9]{1,10}$`)
)

func (v *checker) proxyServer() {
	c := v.c
	s := c.Proxy
	if s == nil {
		return
	}
	p, _ := ProxyServer(c)
	where := func(f string) []string { return at("proxy", f) }
	refs(v, byName(c.Zones, func(z api.Zone) string { return z.Name }), "zone", List(s.From), where("from"))
	refs(v, byName(c.Addresses, func(a api.Address) string { return a.Name }), "address object", List(s.Sources), where("sources"))
	if t := Str(s.Tag); t != "" {
		if _, ok := Tag(c, t); !ok {
			v.add(where("tag"), "There is no tag named %q", t)
		}
	}
	for _, e := range List(s.BlockSites) {
		name, _, _ := strings.Cut(e, "/")
		rest := strings.TrimPrefix(e, name)
		if name != "*" && !HostName(name) || name == "*" && len(rest) < 2 || rest != "" && !sitePathRE.MatchString(rest) {
			v.add(where("blockSites"), "%q is not a site. Enter one such as example.com, example.com/games or */ads/", e)
		}
	}
	for _, e := range List(s.BlockFiles) {
		if !fileEndRE.MatchString(e) {
			v.add(where("blockFiles"), "%q is not the ending of a file. Enter it in small letters and without the dot, such as exe", e)
		}
	}
	refs(v, fileTypesOf(c), "file type", List(s.BlockFileTypes), where("blockFileTypes"))
	if n := Str(s.WebFilter); n != "" {
		ref(v, byName(List(c.WebFilters), func(f api.WebFilter) string { return f.Name }), "web filter", n, where("webFilter"))
	}
	v.appNames(List(s.BlockApps), where("blockApps"))
	used := map[int]string{}
	for _, k := range ProxyProtocols {
		n, field := ProxyPort(p, k), string(k)+"Port"
		if n < 1024 || n > 65535 || n >= 20000 && n <= ProxyDataTo || n >= 5300 && n <= 5310 {
			v.add(where(field), "Use a port from 1024 to 65535. The firewall needs 5300 to 5310 and 20000 to %d itself", ProxyDataTo)
		}
		if other := used[n]; other != "" {
			v.add(where(field), "%s uses this port too", other)
		}
		used[n] = string(k)
	}
	for _, k := range List(s.Protocols) {
		if !k.Valid() {
			v.add(where("protocols"), "Choose http, socks or ftp")
		}
	}
	if !Bool(s.Enabled) {
		return
	}
	from := List(s.From)
	if len(from) == 0 {
		v.add(where("from"), "Choose the zones whose devices may use the proxy")
	}
	if len(from) > maxProxyZones {
		v.add(where("from"), "At most %d zones can use the proxy", maxProxyZones)
	}
	plain := c
	plain.ThreatBlocking, plain.BlockAttackers = nil, nil // these can name zones inside too
	outside, inVrf := InternetZones(plain), v.zonesInVrf()
	g, guests := Guests(c)
	for _, z := range from {
		switch {
		case slices.Contains(outside, z):
			v.add(where("from"), "The internet comes in at %s. Anybody could use the proxy to hide behind this firewall", z)
		case inVrf[z]:
			v.add(where("from"), "%s has interfaces in a VRF, which cannot use the proxy yet", z)
		case guests && slices.Contains(List(g.Zones), z):
			v.add(where("from"), "Guests in %s have to sign in on a page first, and the proxy would be a way around it", z)
		}
	}
	taken := func(port int, zones []string, what string) {
		for _, k := range List(p.Protocols) {
			if k.Valid() && ProxyPort(p, k) == port && slices.ContainsFunc(zones, func(z string) bool { return slices.Contains(from, z) }) {
				v.add(where(string(k)+"Port"), "%s uses this port", what)
			}
		}
		if port >= ProxyPorts && port <= ProxyDataTo {
			v.add(where("enabled"), "%s uses port %d. The proxy needs %d to %d itself", what, port, ProxyPorts, ProxyDataTo)
		}
	}
	if b, on := Bastion(c); on {
		taken(*b.Port, List(b.From), "The SSH bastion")
	}
	if g, on := AiGateway(c); on {
		taken(*g.Port, List(g.From), "The AI gateway")
	}
	for _, x := range Published(c) {
		for _, k := range List(p.Protocols) {
			if k.Valid() && ProxyPort(p, k) == x.Port && slices.ContainsFunc(x.From, func(z string) bool { return slices.Contains(from, z) }) {
				v.add(where(string(k)+"Port"), "%s uses this port", serviceNamed(x))
			}
		}
	}
}
