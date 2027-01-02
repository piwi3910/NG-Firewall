package model

import (
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	defaultWebPort = 4443
	// WebRedirectPort answers what comes in on port 443, and redirects it to the
	// web interface. Nothing listens on 443 itself, so other services can have it.
	WebRedirectPort = 28100
	// webService is what policies to the firewall for port 443 get as well.
	webService = "kvguard-web-interface"
)

// WebPort is the TCP port of the web interface and API.
func WebPort(c Config) int {
	if p := c.System.WebPort; p != nil {
		return *p
	}
	return defaultWebPort
}

// WebAddress is where the web interface is on host, which can be an IP address.
func WebAddress(c Config, host string) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := WebPort(c); p != 443 {
		host += ":" + strconv.Itoa(p)
	}
	return "https://" + host
}

// webHost is the name of the web interface in its public address, without a port.
func webHost(c Config) string {
	u, err := url.Parse(Str(c.SignIn.Url))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// DecidesAbout reports whether the services of p, a policy to the firewall, include a
// port. Those for port 443 include the web interface, see withWebPolicies.
func DecidesAbout(c Config, p api.Policy, protocol api.ServiceProtocol, port int) bool {
	ports := PortsOf(c, List(p.Services))
	return ports.Has(protocol, port) || protocol == api.ServiceProtocolTcp && port == WebPort(c) && ports.Has(protocol, 443)
}

// opensWeb reports whether p lets somebody in z reach the web interface.
func opensWeb(c Config, p api.Policy, z string) bool {
	return !Bool(p.Disabled) && p.To == Firewall && p.Action == api.PolicyActionAllow && (p.From == z || p.From == "") &&
		DecidesAbout(c, p, api.ServiceProtocolTcp, WebPort(c))
}

// ReachesWeb reports whether somebody in z may use the web interface, by the access
// of the zone or by a policy. c is an effective configuration.
func ReachesWeb(c Config, z api.Zone) bool {
	return slices.Contains(List(z.Access), api.ZoneAccessHttps) ||
		slices.ContainsFunc(c.Policies, func(p api.Policy) bool { return opensWeb(c, p, z.Name) })
}

// RedirectsToWeb reports whether port 443 leads to the web interface and API for z, where
// nothing is published on it. c is an effective configuration.
func RedirectsToWeb(c Config, z api.Zone) bool {
	return WebPort(c) != 443 && !slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool {
		s := Openvpn(i)
		return OpenvpnServes(i) && !Bool(i.Disabled) && OpenvpnTCP(s) && OpenvpnListens(s) == 443
	}) && Manages(c, z, WebPort(c))
}

// withWebPolicies lets policies to the firewall for port 443 also decide about the web
// interface, wherever it is. They are from when it was there, or from somebody who
// thinks of HTTPS. Otherwise moving it would lock out those that a policy
// allows, and let in those that one denies.
func withWebPolicies(c Config) Config {
	if WebPort(c) == 443 {
		return c
	}
	used := false
	out := slices.Clone(c.Policies)
	for i, p := range out {
		ports := PortsOf(c, List(p.Services))
		if p.To == Firewall && ports != nil && ports.Has(api.ServiceProtocolTcp, 443) && !slices.Contains(*p.Services, webService) {
			l := append(slices.Clone(*p.Services), webService)
			out[i].Services, used = &l, true
		}
	}
	if !used {
		return c
	}
	c.Policies = out
	c.Services = append(slices.Clone(c.Services), api.Service{Name: webService, Protocol: api.ServiceProtocolTcp,
		Ports: &[]string{strconv.Itoa(WebPort(c)), strconv.Itoa(WebRedirectPort)}})
	return c
}

// KeepWebPort leaves the web interface on port 443, where it was before it had a port
// of its own, if a configuration from then uses the new port for something else.
func KeepWebPort(c *Config) {
	if c.System.WebPort != nil {
		return
	}
	v := &checker{c: Effective(*c)}
	v.webInterface()
	for _, s := range Published(v.c) {
		if a, err := netip.ParseAddr(Str(s.Address)); err == nil && s.Port == defaultWebPort {
			v.ownAddress(s, a, byName(v.c.Zones, func(z api.Zone) string { return z.Name }), nil)
		}
	}
	for _, i := range v.c.Interfaces {
		if s := Openvpn(i); OpenvpnServes(i) && OpenvpnTCP(s) && OpenvpnListens(s) == defaultWebPort {
			v.add(nil, "")
		}
	}
	if len(v.problems) > 0 {
		c.System.WebPort = Ptr(443)
	}
}

// occupied443 says what else gets port 443 from some zone.
func (v *checker) occupied443() string {
	for _, z := range v.c.Zones {
		if by := Occupied(v.c, z.Name, netip.Addr{}, "tcp", 443); by != "" && len(z.Interfaces) > 0 {
			return by
		}
	}
	return ""
}

// webInterface keeps the port of the web interface and API for them, where a zone may
// use them.
func (v *checker) webInterface() {
	c, port := v.c, WebPort(v.c)
	p := at("system", "webPort")
	switch {
	case port < 1 || port > 65535:
		v.add(p, "The port must be between 1 and 65535")
		return
	case port == 22 || port == 53 || port == 80:
		v.add(p, "Port %d is for another service of the firewall", port)
	case port >= 20000 && port <= WebRedirectPort || port >= 5300 && port <= 5310:
		v.add(p, "The firewall needs 5300 to 5310 and 20000 to %d itself", WebRedirectPort)
	}
	const taken = "The web interface uses port %d. Use another port, or move the web interface"
	// These listen for every zone, or stand in the way of the web interface there.
	if b, on := Bastion(c); on && *b.Port == port {
		v.add(at("bastion", "port"), taken, port)
	}
	if g, on := AiGateway(c); on && *g.Port == port {
		v.add(at("aiGateway", "port"), taken, port)
	}
	if IsServer(c) && CentralServerPort(c) == port {
		v.add(at("central", "port"), taken, port)
	}
	if s, on := ProxyServer(c); on {
		for _, k := range List(s.Protocols) {
			if k.Valid() && ProxyPort(s, k) == port {
				v.add(at("proxy", string(k)+"Port"), taken, port)
			}
		}
	}
	zones := byName(c.Zones, func(z api.Zone) string { return z.Name })
	for _, d := range c.DestinationNat {
		z := zones[d.From]
		if !Manages(c, z, port) || !v.takes(d, z, port) {
			continue
		}
		where := at("destinationNat", d.Name, "address")
		if Str(d.Address) == "" {
			v.add(where, "Zone %s needs port %d to reach the web interface. Enter another address of the firewall as destination, or use another port", z.Name, port)
		} else if a, ok := oneAddress(*d.Address); ok {
			if i := v.lastAddress(z, a, port); i != "" {
				v.add(where, "Zone %s needs port %d of %s to reach the web interface. Add another address to %s, or use another port", z.Name, port, a, i)
			} else {
				v.perhapsLeased(z, a, port, where)
			}
		}
	}
	internet := InternetZones(c)
	for _, s := range Published(c) {
		if s.Port != port {
			continue
		}
		for _, n := range s.From {
			if !Manages(c, zones[n], port) {
				continue
			}
			if a, err := netip.ParseAddr(Str(s.Address)); err == nil {
				v.perhapsLeased(zones[n], a, port, at("publishedServices", s.Name, "address"))
			} else if port != 443 {
				v.add(at("publishedServices", s.Name, "port"), taken, port)
			} else if slices.Contains(internet, n) {
				v.add(at("publishedServices", s.Name, "from"), "Visitors from zone %s would get the web interface on port %d. Move the web interface to another port, or enter an address just for this", n, port)
			}
		}
	}
}

// perhapsLeased refuses an address that the configuration does not give to the
// firewall, in a zone with DHCP. It could be the one from there, and the only way in.
func (v *checker) perhapsLeased(z api.Zone, a netip.Addr, port int, path []string) {
	if slices.Contains(OwnAddresses(v.c), a) {
		return
	}
	for _, i := range v.c.Interfaces {
		if slices.Contains(z.Interfaces, i.Name) && i.Mode == api.InterfaceModeDhcp {
			v.add(path, "%s can be the address that %s gets from DHCP, where zone %s reaches the web interface on port %d. Add it to the addresses of %s, or use another port", a, i.Name, z.Name, port, i.Name)
			return
		}
	}
}
