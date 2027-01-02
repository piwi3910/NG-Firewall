package model

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Tunnels between sites are WireGuard interfaces that the firewall makes
// itself, one for each pair of a line here and a line there. All sites share
// such an interface, except hubs: a hub passes on traffic of others, and
// WireGuard ties each sender on an interface to one peer. So every hub has
// interfaces of its own.

const (
	sdwanPort  = 51900
	sdwanLines = 4 // on each side
	sdwanHubs  = 4
	// SdwanPrefix holds the addresses that only the tunnels themselves use.
	SdwanPrefix = "fd6e:6766::/32"
)

var sdwanName = regexp.MustCompile(`^sdw[0-9]-`)

// Sdwan returns the SD-WAN settings, never nil.
func Sdwan(c Config) api.Sdwan {
	if c.Sdwan == nil {
		return api.Sdwan{}
	}
	return *c.Sdwan
}

// SdwanLines lists the internet lines.
func SdwanLines(c Config) []api.SdwanLine { return List(Sdwan(c).Lines) }

// OverlayPeer is another site on a tunnel interface.
type OverlayPeer struct {
	Site    api.SdwanSite
	Address netip.Addr // of the site on this interface
	// Endpoint is where to connect to, or empty when the site connects to us.
	Endpoint string
}

// OverlayLink is a tunnel interface: one line here to one line there.
type OverlayLink struct {
	Name    string
	Hub     int           // number of the hub it leads to, 0 for ordinary sites
	Line    api.SdwanLine // the line here
	Remote  int           // the number of the line there
	Port    int
	Address netip.Addr
	Peers   []OverlayPeer
}

// OwnSite is the entry of this firewall in the list of sites.
func OwnSite(c Config) (api.SdwanSite, bool) {
	s := Sdwan(c)
	for _, x := range List(s.Sites) {
		if Str(s.Name) != "" && x.Name == *s.Name {
			return x, true
		}
	}
	return api.SdwanSite{}, false
}

func siteLine(s api.SdwanSite, number int) (address string, ok bool) {
	for _, l := range List(s.Lines) {
		if l.Number == strconv.Itoa(number) {
			return Str(l.Address), true
		}
	}
	return "", false
}

// overlayAddress follows from the key, so both sides know it without asking.
func overlayAddress(key string, hub, line, remote int) netip.Addr {
	h := sha256.Sum256([]byte(key))
	b := netip.MustParsePrefix(SdwanPrefix).Addr().As16()
	b[5], b[6], b[7] = byte(hub), byte(line), byte(remote)
	copy(b[8:], h[:8])
	return netip.AddrFrom16(b)
}

// SdwanPorts gives the first UDP port of tunnels between sites, and how many there are.
func SdwanPorts(c Config) (first, n int) {
	return or(Sdwan(c).Port, sdwanPort), (sdwanHubs + 1) * sdwanLines * sdwanLines
}

func overlayPort(c Config, hub, line, remote int) int {
	base, _ := SdwanPorts(c)
	return base + (hub*sdwanLines+line-1)*sdwanLines + remote - 1
}

// connected tells whether two sites have tunnels between them.
func connected(a, b api.SdwanSite) bool {
	return Int(a.Hub) > 0 || Int(b.Hub) > 0 || Bool(a.Direct) && Bool(b.Direct)
}

// Overlay lists the tunnel interfaces to other sites.
func Overlay(c Config) []OverlayLink {
	own, ok := OwnSite(c)
	key := WireguardPublic(Str(Sdwan(c).PrivateKey))
	if !ok || key == "" {
		return nil
	}
	links := map[string]*OverlayLink{}
	for _, s := range List(Sdwan(c).Sites) {
		if s.Name == own.Name || Str(s.PublicKey) == "" || !connected(own, s) {
			continue
		}
		hub := Int(s.Hub)
		for _, l := range SdwanLines(c) {
			n := Int(l.Number)
			here, ok := siteLine(own, n)
			if n == 0 || !ok {
				continue
			}
			for _, r := range List(s.Lines) {
				there := Str(r.Address)
				remote, err := strconv.Atoi(r.Number)
				if err != nil || remote < 1 || remote > sdwanLines || here == "" && there == "" {
					continue // neither can reach the other
				}
				name := fmt.Sprintf("sdw%d-%d-%d", hub, n, remote)
				if links[name] == nil {
					links[name] = &OverlayLink{Name: name, Hub: hub, Line: l, Remote: remote,
						Port: overlayPort(c, hub, n, remote), Address: overlayAddress(key, hub, n, remote)}
				}
				p := OverlayPeer{Site: s, Address: overlayAddress(*s.PublicKey, Int(own.Hub), remote, n)}
				if there != "" {
					p.Endpoint = net.JoinHostPort(there, strconv.Itoa(overlayPort(c, Int(own.Hub), remote, n)))
				}
				links[name].Peers = append(links[name].Peers, p)
			}
		}
	}
	out := []OverlayLink{}
	for _, l := range links {
		out = append(out, *l)
	}
	slices.SortFunc(out, func(a, b OverlayLink) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// WithOverlay adds the tunnel interfaces to c, and to the zone chosen for them.
func WithOverlay(c Config) Config {
	links := Overlay(c)
	if len(links) == 0 {
		return c
	}
	if _, done := FindInterface(c, links[0].Name); done {
		return c
	}
	c.Interfaces, c.Zones = slices.Clone(c.Interfaces), slices.Clone(c.Zones)
	var names []string
	for _, l := range links {
		names = append(names, l.Name)
		var peers []api.WireguardPeer
		for _, p := range l.Peers {
			networks := []string{"0.0.0.0/0", "::/0"}
			if l.Hub == 0 {
				networks = append([]string{netip.PrefixFrom(p.Address, 128).String()}, List(p.Site.Networks)...)
			}
			peers = append(peers, api.WireguardPeer{Name: p.Site.Name, PublicKey: *p.Site.PublicKey, Networks: &networks, Endpoint: &p.Endpoint, KeepaliveSeconds: Ptr(25)})
		}
		c.Interfaces = append(c.Interfaces, api.Interface{Name: l.Name, Type: api.InterfaceTypeWireguard, Mode: api.InterfaceModeStatic,
			Addresses: &[]string{l.Address.String() + "/128"},
			Wireguard: &api.WireguardSettings{PrivateKey: Sdwan(c).PrivateKey, ListenPort: Ptr(l.Port), Peers: &peers}})
	}
	if Accelerates(c) {
		names = append(names, AccelerationInterface)
	}
	for i, z := range c.Zones {
		if z.Name == Str(Sdwan(c).Zone) {
			c.Zones[i].Interfaces = append(slices.Clone(z.Interfaces), names...)
		}
	}
	return c
}

// SiteTunnel is one way to a site.
type SiteTunnel struct {
	Interface string
	Line      string // the line here
	Weight    int
	Remote    int
	Peer      string // the site at its other end
}

// SiteWays are the ways to a site, both kinds in the order of preference.
type SiteWays struct {
	Site     string
	Networks []netip.Prefix
	Direct   []SiteTunnel
	Through  []SiteTunnel // hubs
}

// Prefixes reads the valid ones of a list of networks.
func Prefixes(l *[]string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range List(l) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

// OtherSites lists the ways to each other site.
func OtherSites(c Config) []SiteWays {
	links := Overlay(c)
	slices.SortStableFunc(links, func(a, b OverlayLink) int {
		return cmp.Or(cmp.Compare(a.Hub, b.Hub), cmp.Compare(Int(a.Line.Number), Int(b.Line.Number)), cmp.Compare(a.Remote, b.Remote))
	})
	to := func(match func(OverlayLink, OverlayPeer) bool) []SiteTunnel {
		var out []SiteTunnel
		for _, l := range links {
			for _, p := range l.Peers {
				if match(l, p) {
					out = append(out, SiteTunnel{l.Name, l.Line.Name, or(l.Line.Weight, 1), l.Remote, p.Site.Name})
				}
			}
		}
		return out
	}
	var out []SiteWays
	for _, s := range List(Sdwan(c).Sites) {
		if s.Name == Str(Sdwan(c).Name) || len(links) == 0 {
			continue
		}
		w := SiteWays{Site: s.Name, Networks: Prefixes(s.Networks),
			Direct:  to(func(_ OverlayLink, p OverlayPeer) bool { return p.Site.Name == s.Name }),
			Through: to(func(l OverlayLink, p OverlayPeer) bool { return l.Hub > 0 && p.Site.Name != s.Name })}
		if len(w.Direct)+len(w.Through) > 0 {
			out = append(out, w)
		}
	}
	return out
}

func or(n *int, other int) int {
	if n == nil {
		return other
	}
	return *n
}

// Steered reports whether r chooses between lines.
func Steered(r api.PolicyRoute) bool {
	return !Bool(r.Disabled) && !Bool(r.Normal) && (len(List(r.Lines)) > 0 || Str(r.Site) != "")
}

// LinesOf lists the lines r chooses from, in its order.
func LinesOf(c Config, r api.PolicyRoute) []api.SdwanLine {
	return pickLines(c, List(r.Lines), Str(r.Site) != "")
}

// DefaultLines lists the lines that take the place of the default route.
func DefaultLines(c Config) []api.SdwanLine { return pickLines(c, List(Sdwan(c).DefaultLines), false) }

func pickLines(c Config, names []string, all bool) []api.SdwanLine {
	lines := SdwanLines(c)
	if len(names) == 0 && all {
		lines = slices.Clone(lines)
		slices.SortStableFunc(lines, func(a, b api.SdwanLine) int { return cmp.Compare(Int(a.Number), Int(b.Number)) })
		return lines
	}
	var out []api.SdwanLine
	for _, n := range names {
		for _, l := range lines {
			if l.Name == n {
				out = append(out, l)
			}
		}
	}
	return out
}

// Gateway returns the next router of a line. It is not valid for an interface
// that knows its own.
func Gateway(l api.SdwanLine) netip.Addr {
	a, _ := netip.ParseAddr(Str(l.Gateway))
	return a
}

func (v *checker) sdwan() {
	s := Sdwan(v.c)
	ifaces, _ := named(v)
	vrfOf := VrfOf(v.c)
	qualities := map[string]api.SdwanQuality{}
	for _, q := range List(s.Qualities) {
		p := func(f ...string) []string { return append(at("sdwan", "qualities", q.Name), f...) }
		if _, dup := qualities[q.Name]; dup || !nameRE.MatchString(q.Name) {
			v.add(p(), "Give each quality its own name. %s", nameRule)
		}
		qualities[q.Name] = q
		if q.LatencyMs == nil && q.JitterMs == nil && q.LossPercent == nil {
			v.add(p(), "Set at least one limit")
		}
		within(v, p("latencyMs"), q.LatencyMs, 1, 10000)
		within(v, p("jitterMs"), q.JitterMs, 1, 10000)
		within(v, p("lossPercent"), q.LossPercent, 1, 100)
	}
	lines := map[string]api.SdwanLine{}
	numbers, ways := map[int]string{}, map[string]string{}
	for _, l := range SdwanLines(v.c) {
		p := func(f ...string) []string { return append(at("sdwan", "lines", l.Name), f...) }
		if _, dup := lines[l.Name]; dup || !nameRE.MatchString(l.Name) {
			v.add(p(), "Give each line its own name. %s", nameRule)
		}
		lines[l.Name] = l
		ref(v, ifaces, "interface", l.Interface, p("interface"))
		i := ifaces[l.Interface]
		gw := Gateway(l)
		switch {
		case i.Name == "":
		case vrfOf[i.Name] != "":
			v.add(p("interface"), "%s is in VRF %s. Lines work only in the main routing table", i.Name, vrfOf[i.Name])
		case i.Type == api.InterfaceTypeTailscale || i.Type == api.InterfaceTypeCloudflared:
			v.add(p("interface"), "%s cannot take traffic for other networks", i.Name)
		case i.Type == api.InterfaceTypeMobile && Bool(Mobile(i).OnDemand):
			v.add(p("interface"), "%s connects only on demand, and a line must always be connected to be measured. Turn off on-demand for it", i.Name)
		case Str(l.Gateway) == "" && CarriesEthernet(i.Type) && i.Mode != api.InterfaceModeDhcp:
			v.add(p("gateway"), "%s does not know its next router. Set the gateway", i.Name)
		case Str(l.Gateway) != "" && (!gw.IsValid() || gw.Zone() != "" || gw.Is4In6()):
			v.add(p("gateway"), "%q is not an IP address", *l.Gateway)
		case gw.IsValid() && GatewayInterfaceIn(v.c, "", gw) != i.Name:
			v.add(p("gateway"), "%s is not in the network of %s", gw, i.Name)
		}
		way := l.Interface + " " + gw.String()
		if other := ways[way]; other != "" && l.Interface != "" {
			v.add(p("interface"), "Line %s is the same one", other)
		}
		ways[way] = l.Name
		for _, t := range List(l.Targets) {
			if a, err := netip.ParseAddr(t); err != nil || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
				v.add(p("targets"), "%q is not an IP address", t)
			} else if gw.IsValid() && gw.Is4() != a.Is4() {
				v.add(p("targets"), "%s cannot be reached through the gateway %s. Both must be IPv4 or both IPv6", a, gw)
			}
		}
		within(v, p("weight"), l.Weight, 1, 100)
		within(v, p("number"), l.Number, 1, sdwanLines)
		if n := Int(l.Number); n > 0 {
			if other := numbers[n]; other != "" {
				v.add(p("number"), "%s has the same number", other)
			}
			numbers[n] = l.Name
		}
	}
	if s.IntervalMs != nil {
		within(v, at("sdwan", "intervalMs"), s.IntervalMs, 100, 60000)
	}
	within(v, at("sdwan", "failures"), s.Failures, 2, 100)
	if s.Port != nil {
		within(v, at("sdwan", "port"), s.Port, 1024, 65400)
	}
	refs(v, lines, "SD-WAN line", List(s.DefaultLines), at("sdwan", "defaultLines"))
	if q := Str(s.SiteQuality); q != "" {
		ref(v, qualities, "quality", q, at("sdwan", "siteQuality"))
	}
	v.sdwanSites(s)
	v.steeredRoutes(lines, qualities)
	v.steering(lines, qualities)
	if n := pathCount(v.c); n > MaxPaths {
		v.add(at("sdwan"), "Lines, tunnels and policy routes together need %d ways out, and %d are possible. Use fewer lines or hubs", n, MaxPaths)
	}
}

func (v *checker) sdwanSites(s api.Sdwan) {
	names, hubs, keys := map[string]bool{}, map[int]string{}, map[string]string{}
	type network struct {
		site string
		p    netip.Prefix
	}
	var nets []network
	for _, x := range List(s.Sites) {
		p := func(f ...string) []string { return append(at("sdwan", "sites", x.Name), f...) }
		if names[x.Name] || !nameRE.MatchString(x.Name) {
			v.add(p(), "Give each site its own name. %s", nameRule)
		}
		names[x.Name] = true
		if k := Str(x.PublicKey); k != "" {
			if !wireguardKey(k) {
				v.add(p("publicKey"), "This is not a public key. The command show sdwan on that firewall prints it")
			} else if other := keys[k]; other != "" {
				v.add(p("publicKey"), "%s has the same key", other)
			}
			keys[k] = x.Name
			if own := WireguardPublic(Str(s.PrivateKey)); x.Name == Str(s.Name) && own != "" && own != k {
				v.add(p("publicKey"), "The key of this firewall is %s", own)
			}
		}
		for _, n := range v.networks(List(x.Networks), p("networks")) {
			if n.Bits() == 0 {
				v.add(p("networks"), "%s means everything. Use a policy route with this site for internet traffic", n)
				continue
			}
			for _, o := range nets {
				if o.p.Overlaps(n) {
					v.add(p("networks"), "%s overlaps with %s of %s", n, o.p, o.site)
				}
			}
			nets = append(nets, network{x.Name, n})
		}
		seen, address := map[string]bool{}, false
		for _, l := range List(x.Lines) {
			lp := func(f string) []string { return p("lines", l.Number, f) }
			if n, err := strconv.Atoi(l.Number); err != nil || n < 1 || n > sdwanLines || l.Number != strconv.Itoa(n) || seen[l.Number] {
				v.add(lp("number"), "Give each line its own number, from 1 to %d", sdwanLines)
			}
			seen[l.Number] = true
			if a := Str(l.Address); a != "" {
				address = true
				if !HostOrAddress(a) {
					v.add(lp("address"), "%q is not a name or address", a)
				}
			}
		}
		within(v, p("hub"), x.Hub, 1, sdwanHubs)
		if n := Int(x.Hub); n > 0 {
			if other := hubs[n]; other != "" {
				v.add(p("hub"), "%s has the same number", other)
			}
			hubs[n] = x.Name
			if !address {
				v.add(p("lines"), "A hub needs a line with an address, so that the others can reach it")
			}
		}
	}
	for _, i := range v.c.Interfaces {
		if v.c.Sdwan != nil && sdwanName.MatchString(i.Name) {
			v.add(at("interfaces", i.Name), "Names like this are for the tunnels between sites. Choose another one")
		}
	}
	links := Overlay(v.c)
	if z := Str(s.Zone); z != "" || len(links) > 0 {
		zones := byKey(v.c.Zones, func(z api.Zone) string { return z.Name })
		ref(v, zones, "zone", z, at("sdwan", "zone"))
		for _, i := range zones[z].Interfaces {
			if x := VrfOf(v.c)[i]; x != "" {
				v.add(at("sdwan", "zone"), "The zone has %s, which is in VRF %s. Use a zone of the main routing table", i, x)
			}
		}
	}
	ports := map[int]bool{TailscalePort: true, 4500: true}
	for _, i := range v.c.Interfaces {
		if p := Wireguard(i).ListenPort; p != nil {
			ports[*p] = true
		}
		if OpenvpnServes(i) && !OpenvpnTCP(Openvpn(i)) {
			ports[OpenvpnListens(Openvpn(i))] = true
		}
		if p := TunnelOf(i).Port; p != nil {
			ports[*p] = true
		}
	}
	for _, l := range links {
		if ports[l.Port] {
			v.add(at("sdwan", "port"), "Port %d is needed for tunnels to other sites and already used by another tunnel", l.Port)
		}
	}
}

// choosesLines checks the lines, the hub and the quality that r names.
func (v *checker) choosesLines(r api.PolicyRoute, lines map[string]api.SdwanLine, qualities map[string]api.SdwanQuality, p func(string) []string) {
	refs(v, lines, "SD-WAN line", List(r.Lines), p("lines"))
	if q := Str(r.Quality); q != "" {
		ref(v, qualities, "quality", q, p("quality"))
	}
	n := Str(r.Site)
	if n == "" {
		return
	}
	sites := byKey(List(Sdwan(v.c).Sites), func(s api.SdwanSite) string { return s.Name })
	ref(v, sites, "site", n, p("site"))
	if x, ok := sites[n]; ok && Int(x.Hub) == 0 {
		v.add(p("site"), "%s is not a hub. Only a hub passes on traffic", n)
	} else if n == Str(Sdwan(v.c).Name) {
		v.add(p("site"), "%s is this firewall", n)
	}
	for _, l := range LinesOf(v.c, r) {
		if l.Number == nil && len(List(r.Lines)) > 0 {
			v.add(p("lines"), "Line %s has no number, so it has no tunnels to other sites", l.Name)
		}
	}
}

// steeredRoutes checks the policy routes that choose between lines.
func (v *checker) steeredRoutes(lines map[string]api.SdwanLine, qualities map[string]api.SdwanQuality) {
	for _, r := range List(v.c.PolicyRoutes) {
		if SteeringOf(r) != "" {
			continue // checked with its rule
		}
		p := func(f string) []string { return at("policyRoutes", r.Name, f) }
		v.choosesLines(r, lines, qualities, p)
		if r.Prefer != nil && !r.Prefer.Valid() {
			v.add(p("prefer"), "%q is not a way to choose", *r.Prefer)
		}
		chooses := len(List(r.Lines)) > 0 || Str(r.Site) != ""
		if !chooses {
			if Str(r.Quality) != "" || r.Prefer != nil {
				v.add(p("lines"), "Choose the SD-WAN lines to prefer or measure")
			}
			continue
		}
		if zoneVrf(v.c, r.From) != "" {
			v.add(p("from"), "Zone %s is in a VRF. SD-WAN works only in the main routing table", r.From)
		}
	}
}

// pathCount tells how many ways out get a number, at most.
func pathCount(c Config) int {
	ways := map[string]bool{}
	links := len(Overlay(c))
	n := len(SdwanLines(c)) + links
	for _, r := range List(c.PolicyRoutes) {
		all := Replaces(r)
		switch {
		case Bool(r.Disabled) || Bool(r.Normal):
		case !Steered(r):
			n++
		case Str(r.Site) != "":
			if k := fmt.Sprintf("site %v", all); !ways[k] {
				ways[k] = true
				n += links
			}
		default:
			for _, l := range List(r.Lines) {
				ways[fmt.Sprintf("%s %v %v", l, all, Bool(r.Strict))] = true
			}
		}
	}
	return n + len(ways)
}
