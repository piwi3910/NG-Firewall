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

// Files of FRRouting, which runs the routing protocols.
const (
	FrrFile        = "/etc/frr/frr.conf"
	FrrDaemonsFile = "/etc/frr/daemons"
	FrrUnit        = "frr.service"
)

// FilesUseObjects reports whether generated files, and not only rules, change
// with the contents of address objects.
func FilesUseObjects(c model.Config) bool {
	if len(model.Published(c)) > 0 {
		return true
	}
	for _, t := range model.RoutingTables(c) {
		if len(t.Routes) > 0 || slices.ContainsFunc(model.List(t.Bgp.Neighbors), func(n api.BgpNeighbor) bool {
			return len(model.List(n.Accept))+len(model.List(n.Announce)) > 0
		}) {
			return true
		}
	}
	return false
}

// Dynamic reports whether a routing protocol is on.
func Dynamic(c model.Config) bool {
	return slices.ContainsFunc(model.RoutingTables(c), model.RoutingIn.Dynamic)
}

func frr(r *Rendered, c model.Config, contents objects.Contents) {
	// Without protocols the file stays, but empty: it may have had passwords.
	r.Files[FrrFile] = File{Content: frrConfig(c, contents), Mode: 0o600}
	r.Files[FrrDaemonsFile] = File{Content: frrDaemons(c), Mode: 0o644}
	if Dynamic(c) {
		r.Units = append(r.Units, Unit{Name: FrrUnit, Files: []string{FrrFile, FrrDaemonsFile}, Check: []string{"vtysh", "-C", "-f"}, Reload: true, Leader: true})
	}
}

// frrDaemons turns on only the programs that are needed.
func frrDaemons(c model.Config) string {
	on := map[string]bool{}
	for _, t := range model.RoutingTables(c) {
		on["bgpd"] = on["bgpd"] || t.HasBgp()
		on["ospfd"] = on["ospfd"] || t.HasOspf()
		on["ospf6d"] = on["ospf6d"] || t.HasOspf() && model.Bool(t.Ospf.Ipv6)
		on["isisd"] = on["isisd"] || t.HasIsis()
		on["ripd"] = on["ripd"] || t.HasRip()
		on["ripngd"] = on["ripngd"] || t.HasRip() && model.Bool(t.Rip.Ipv6)
		on["bfdd"] = on["bfdd"] || t.HasBfd()
	}
	var b strings.Builder
	b.WriteString(header)
	for _, d := range []string{"bgpd", "ospfd", "ospf6d", "ripd", "ripngd", "isisd", "bfdd"} {
		state := "no"
		if on[d] {
			state = "yes"
		}
		fmt.Fprintf(&b, "%s=%s\n", d, state)
	}
	b.WriteString("vtysh_enable=yes\nzebra_options=\"  -A 127.0.0.1 -s 90000000\"\nmgmtd_options=\"  -A 127.0.0.1\"\nstaticd_options=\"-A 127.0.0.1\"\n")
	for _, d := range []string{"bgpd", "ospfd", "ripd", "isisd", "bfdd"} {
		fmt.Fprintf(&b, "%s_options=\"   -A 127.0.0.1\"\n", d)
	}
	b.WriteString("ospf6d_options=\" -A ::1\"\nripngd_options=\" -A ::1\"\n")
	return b.String()
}

type frrText struct {
	strings.Builder
	c        model.Config
	contents objects.Contents
	ifaces   map[string][]string // settings per interface, from all protocols
}

func (f *frrText) line(format string, args ...any) { fmt.Fprintf(f, format+"\n", args...) }

func (f *frrText) onInterface(name, format string, args ...any) {
	f.ifaces[name] = append(f.ifaces[name], fmt.Sprintf(format, args...))
}

func frrConfig(c model.Config, contents objects.Contents) string {
	f := &frrText{c: c, contents: contents, ifaces: map[string][]string{}}
	f.WriteString("! Written by ngfwd. Changes made here are lost.\n")
	if !Dynamic(c) {
		return f.String()
	}
	f.line("frr defaults traditional")
	f.line("hostname %s", c.System.Hostname)
	f.line("log syslog informational")
	f.line("service integrated-vtysh-config")
	// A default route is announced only where the configuration says so.
	f.line("ip prefix-list default4 seq 5 permit 0.0.0.0/0")
	f.line("ipv6 prefix-list default6 seq 5 permit ::/0")
	f.line("route-map no-default4 deny 10\n match ip address prefix-list default4\nexit")
	f.line("route-map no-default4 permit 20\nexit")
	f.line("route-map no-default6 deny 10\n match ipv6 address prefix-list default6\nexit")
	f.line("route-map no-default6 permit 20\nexit")
	for _, t := range model.RoutingTables(c) {
		if t.Dynamic() {
			f.table(t)
		}
	}
	for _, i := range c.Interfaces {
		// Also without settings. For an interface that is not in the file, the
		// reload would try to delete it, fail and leave its old settings.
		f.line("%s\nexit", strings.Join(append([]string{"interface " + i.Name}, f.ifaces[i.Name]...), "\n "))
	}
	return f.String()
}

// named gives a list its own name in each routing table.
func named(t model.RoutingIn, name string) string {
	if t.Vrf == "" {
		return name
	}
	return name + "@" + t.Vrf
}

func (f *frrText) prefixList(name string, v4 bool, networks []netip.Prefix, longer bool) {
	ip, bits := "ipv6", 128
	if v4 {
		ip, bits = "ip", 32
	}
	if len(networks) == 0 {
		f.line("%s prefix-list %s seq 5 deny any", ip, name)
	}
	for i, p := range networks {
		more := ""
		if longer && p.Bits() < bits {
			more = fmt.Sprintf(" le %d", bits)
		}
		f.line("%s prefix-list %s seq %d permit %s%s", ip, name, 5*(i+1), p, more)
	}
}

// static lists the static routes of a table. FRRouting sees them only as
// routes of the kernel, mixed with those from DHCP and PPPoE.
func (f *frrText) static(t model.RoutingIn) {
	for _, v4 := range []bool{true, false} {
		var ps []netip.Prefix
		for _, r := range t.Routes {
			for _, p := range routeNetworks(r, f.contents) {
				if p.Addr().Is4() == v4 && p.Bits() > 0 && !slices.Contains(ps, p) {
					ps = append(ps, p)
				}
			}
		}
		slices.SortFunc(ps, func(a, b netip.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return a.Bits() - b.Bits()
		})
		ip, n := "ipv6", "6"
		if v4 {
			ip, n = "ip", "4"
		}
		name := named(t, "static"+n)
		f.prefixList(name, v4, ps, false)
		f.line("route-map %s permit 10\n match %s address prefix-list %s\nexit", name, ip, name)
	}
}

func words[T ~string](l *[]T) []string {
	var out []string
	if l != nil {
		for _, w := range *l {
			out = append(out, string(w))
		}
	}
	return out
}

// source translates where routes come from. ok is false for a protocol that
// is off, or has nothing for this IP version.
func source(t model.RoutingIn, word string, v4 bool) (proto, routeMap string, ok bool) {
	n := "6"
	if v4 {
		n = "4"
	}
	switch word {
	case "static":
		return "kernel", named(t, "static"+n), true
	case "connected":
		return "connected", "no-default" + n, true
	case "ospf":
		if !v4 {
			word = "ospf6"
		}
		ok = t.HasOspf() && (v4 || model.Bool(t.Ospf.Ipv6))
	case "rip":
		if !v4 {
			word = "ripng"
		}
		ok = t.HasRip() && (v4 || model.Bool(t.Rip.Ipv6))
	case "bgp":
		ok = t.HasBgp()
	case "isis":
		ok = t.HasIsis()
	}
	return word, "no-default" + n, ok
}

func (f *frrText) redistribute(t model.RoutingIn, words []string, v4 bool, format string) {
	for _, w := range words {
		if proto, m, ok := source(t, w, v4); ok {
			f.line(format, proto, m)
		}
	}
}

func (f *frrText) table(t model.RoutingIn) {
	vrf := ""
	if t.Vrf != "" {
		vrf = " vrf " + t.Vrf
	}
	f.static(t)
	profile := named(t, "ngfw")
	if t.HasBfd() {
		f.line("bfd\n profile %s\n  detect-multiplier %d\n  transmit-interval %d\n  receive-interval %d\n exit\nexit",
			profile, or(t.Bfd.Multiplier, 3), or(t.Bfd.IntervalMs, 300), or(t.Bfd.IntervalMs, 300))
	}
	if t.HasBgp() {
		f.bgp(t, vrf, profile)
	}
	if t.HasOspf() {
		f.ospf(t, vrf, profile)
	}
	if t.HasIsis() {
		f.isis(t, vrf, profile)
	}
	if t.HasRip() {
		f.rip(t, vrf)
	}
}

// bgpNeighbors lists the neighbors with addresses as FRRouting writes them.
func bgpNeighbors(list []api.BgpNeighbor) []api.BgpNeighbor {
	out := slices.Clone(list)
	for i := range out {
		out[i].Address = model.Canonical(out[i].Address)
	}
	return out
}

func (f *frrText) bgp(t model.RoutingIn, vrf, profile string) {
	own, neighbors := model.Int(t.Bgp.As), bgpNeighbors(model.List(t.Bgp.Neighbors))
	for _, n := range neighbors {
		v4 := isV4(n.Address)
		ip := "ipv6"
		if v4 {
			ip = "ip"
		}
		for i, l := range [][]string{model.List(n.Accept), model.List(n.Announce)} {
			if len(l) == 0 {
				continue
			}
			// The list is behind a route map, because only then a change to it
			// counts for routes that are already there.
			name := named(t, []string{"accept-", "announce-"}[i]+n.Address)
			f.prefixList(name, v4, model.PrefixesOf(f.contents, l, v4), true)
			f.line("route-map %s permit 10\n match %s address prefix-list %s\nexit", name, ip, name)
		}
	}
	routed, _ := model.EvpnOfVrf(f.c, t.Vrf)
	if t.Vrf != "" && routed.Name != "" {
		f.line("vrf %s\n vni %d\nexit-vrf", t.Vrf, model.Int(routed.Tunnel.Id))
	}
	f.line("router bgp %d%s", own, vrf)
	if t.RouterID != "" {
		f.line(" bgp router-id %s", t.RouterID)
	}
	f.line(" bgp log-neighbor-changes\n no bgp ebgp-requires-policy\n no bgp default ipv4-unicast\n bgp network import-check")
	for _, n := range neighbors {
		p := func(format string, args ...any) { f.line(" neighbor "+n.Address+" "+format, args...) }
		p("remote-as %d", n.As)
		if d := strings.Join(strings.Fields(model.Str(n.Description)), " "); d != "" {
			p("description %s", d)
		}
		if model.Bool(n.Disabled) {
			p("shutdown")
		}
		if s := model.Str(n.Password); s != "" {
			p("password %s", s)
		}
		if s := model.Str(n.Source); s != "" {
			p("update-source %s", s)
		}
		// One hop is what FRRouting assumes. It leaves that out of its own
		// configuration, so it would look like a change at every reload.
		if model.Int(n.Multihop) > 1 {
			p("ebgp-multihop %d", *n.Multihop)
		}
		if h := model.Int(n.HoldSeconds); h > 0 {
			p("timers %d %d", max(h/3, 1), h)
		}
		if model.Bool(n.Bfd) {
			p("bfd\n neighbor %s bfd profile %s", n.Address, profile)
		}
	}
	for _, v4 := range []bool{true, false} {
		family := "ipv6"
		if v4 {
			family = "ipv4"
		}
		f.line(" address-family %s unicast", family)
		for _, n := range model.List(t.Bgp.Networks) {
			if isV4(n) == v4 {
				f.line("  network %s", model.Canonical(n))
			}
		}
		f.redistribute(t, words(t.Bgp.Redistribute), v4, "  redistribute %s route-map %s")
		if m := model.Int(t.Bgp.MaxPaths); m > 0 {
			f.line("  maximum-paths %d\n  maximum-paths ibgp %d", m, m)
		}
		for _, n := range neighbors {
			if isV4(n.Address) != v4 {
				continue
			}
			p := func(format string, args ...any) { f.line("  neighbor "+n.Address+" "+format, args...) }
			p("activate")
			if model.Bool(n.NextHopSelf) {
				p("next-hop-self")
			}
			if model.Bool(n.RouteReflectorClient) {
				p("route-reflector-client")
			}
			if model.Bool(n.DefaultRoute) {
				p("default-originate")
			}
			if len(model.List(n.Accept)) > 0 {
				p("route-map %s in", named(t, "accept-"+n.Address))
			}
			if len(model.List(n.Announce)) > 0 {
				p("route-map %s out", named(t, "announce-"+n.Address))
			}
		}
		f.line(" exit-address-family")
	}
	f.evpn(t, routed)
	f.line("exit")
}

func isV4(s string) bool {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Is4()
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

func (f *frrText) ospf(t model.RoutingIn, vrf, profile string) {
	for _, i := range t.OspfInterfaces() {
		area, err := model.Area(model.Str(i.Area))
		if err != nil {
			continue
		}
		set := func(ospf string) {
			p := func(format string, args ...any) { f.onInterface(i.Interface, ospf+" "+format, args...) }
			if model.Bool(i.Passive) {
				p("passive")
			}
			if i.Cost != nil {
				p("cost %d", *i.Cost)
			}
			if i.Priority != nil {
				p("priority %d", *i.Priority)
			}
			if model.Bool(i.PointToPoint) {
				p("network point-to-point")
			}
			if h := model.Int(i.HelloSeconds); h > 0 {
				p("hello-interval %d", h)
				p("dead-interval %d", 4*h)
			}
			if model.Bool(i.Bfd) {
				p("bfd")
				p("bfd profile %s", profile)
			}
			// The area starts the interface, which would otherwise first wait
			// for as long as the usual dead interval.
			p("area %s", area)
		}
		if s := model.Str(i.Password); s != "" {
			f.onInterface(i.Interface, "ip ospf authentication message-digest")
			f.onInterface(i.Interface, "ip ospf message-digest-key 1 md5 %s", s)
		}
		set("ip ospf")
		if model.Bool(t.Ospf.Ipv6) {
			set("ipv6 ospf6")
		}
	}
	for _, v4 := range []bool{true, false} {
		name, id := "ospf6", "ospf6 router-id"
		if v4 {
			name, id = "ospf", "ospf router-id"
		} else if !model.Bool(t.Ospf.Ipv6) {
			continue
		}
		f.line("router %s%s", name, vrf)
		if t.RouterID != "" {
			f.line(" %s %s", id, t.RouterID)
		}
		f.redistribute(t, words(t.Ospf.Redistribute), v4, " redistribute %s route-map %s")
		if model.Bool(t.Ospf.DefaultRoute) {
			f.line(" default-information originate")
		}
		if t.Ospf.Areas != nil {
			for _, a := range *t.Ospf.Areas {
				area, _ := model.Area(a.Area)
				switch a.Type {
				case api.OspfAreaTypeStub:
					f.line(" area %s stub", area)
				case api.OspfAreaTypeTotallyStub:
					f.line(" area %s stub no-summary", area)
				case api.OspfAreaTypeNssa:
					f.line(" area %s nssa", area)
				}
			}
		}
		f.line("exit")
	}
}

func (f *frrText) isis(t model.RoutingIn, vrf, profile string) {
	const tag = "ngfw"
	byName := map[string]api.Interface{}
	for _, i := range f.c.Interfaces {
		byName[i.Name] = i
	}
	mtu := 1500
	for _, i := range t.IsisInterfaces() {
		x := byName[i.Interface]
		if x.Mtu != nil {
			mtu = min(mtu, *x.Mtu)
		} else if model.IsTunnel(x.Type) {
			mtu = min(mtu, 1400)
		}
		p := func(format string, args ...any) { f.onInterface(i.Interface, format, args...) }
		v6 := model.Str(x.PrefixFrom) != "" // a network from the provider
		v4 := x.Mode == api.InterfaceModeDhcp
		for _, a := range model.List(x.Addresses) {
			v4, v6 = v4 || isV4(a), v6 || !isV4(a)
		}
		if v4 || !v6 {
			p("ip router isis %s", tag)
		}
		if v6 {
			p("ipv6 router isis %s", tag)
		}
		if model.Bool(i.Passive) {
			p("isis passive")
		}
		if i.Metric != nil {
			p("isis metric %d", *i.Metric)
		}
		if model.Bool(i.PointToPoint) {
			p("isis network point-to-point")
		}
		if s := model.Str(i.Password); s != "" {
			p("isis password md5 %s", s)
		}
		if model.Bool(i.Bfd) {
			p("isis bfd")
			p("isis bfd profile %s", profile)
		}
	}
	level := api.IsisLevelLevel2
	if t.Isis.Level != nil {
		level = *t.Isis.Level
	}
	f.line("router isis %s%s", tag, vrf)
	f.line(" net %s.%s.00", model.Str(t.Isis.Area), model.IsisSystemID(f.c, t))
	isType, levels := "level-2-only", []string{"level-2"}
	switch level {
	case api.IsisLevelLevel1:
		isType, levels = "level-1", []string{"level-1"}
	case api.IsisLevelLevel12:
		isType, levels = "level-1-2", []string{"level-1", "level-2"}
	}
	f.line(" is-type %s\n metric-style wide", isType)
	if mtu < 1500 {
		f.line(" lsp-mtu %d", mtu-20)
	}
	for _, l := range levels {
		for _, v4 := range []bool{true, false} {
			ip := "ipv6"
			if v4 {
				ip = "ipv4"
			}
			f.redistribute(t, words(t.Isis.Redistribute), v4, " redistribute "+ip+" %s "+l+" route-map %s")
			if model.Bool(t.Isis.DefaultRoute) {
				f.line(" default-information originate %s %s", ip, l)
			}
		}
	}
	f.line("exit")
}

func (f *frrText) rip(t model.RoutingIn, vrf string) {
	for _, i := range t.RipInterfaces() {
		if s := model.Str(i.Password); s != "" {
			f.onInterface(i.Interface, "ip rip authentication mode md5")
			f.onInterface(i.Interface, "ip rip authentication string %s", s)
		}
	}
	for _, v4 := range []bool{true, false} {
		if !v4 && !model.Bool(t.Rip.Ipv6) {
			continue
		}
		if v4 {
			f.line("router rip%s\n version 2", vrf)
		} else {
			f.line("router ripng%s", vrf)
		}
		if model.Bool(t.Rip.DefaultRoute) {
			f.line(" default-information originate")
		}
		for _, i := range t.RipInterfaces() {
			f.line(" network %s", i.Interface)
			if model.Bool(i.Passive) {
				f.line(" passive-interface %s", i.Interface)
			}
		}
		f.redistribute(t, words(t.Rip.Redistribute), v4, " redistribute %s route-map %s")
		f.line("exit")
	}
}

// routingInput lets routing protocols reach the firewall, from the configured
// neighbors and on the interfaces that take part.
func routingInput(c model.Config) []string {
	var out []string
	vrfOf := model.VrfOf(c)
	for _, t := range model.RoutingTables(c) {
		var bfdOn, ospfOn, ripOn []string
		if t.HasBgp() {
			for _, n := range model.List(t.Bgp.Neighbors) {
				if model.Bool(n.Disabled) {
					continue
				}
				m := "ip6 saddr " + n.Address
				if isV4(n.Address) {
					m = "ip saddr " + n.Address
				}
				if t.Vrf != "" {
					m = fmt.Sprintf("iifname %q ", t.Vrf) + m
				}
				out = append(out, m+" tcp dport 179 accept")
				if model.Bool(n.Bfd) {
					out = append(out, m+" udp dport { 3784, 3785, 4784 } accept")
				}
			}
		}
		for _, i := range t.OspfInterfaces() {
			if !model.Bool(i.Passive) {
				ospfOn = append(ospfOn, i.Interface)
				if model.Bool(i.Bfd) {
					bfdOn = append(bfdOn, i.Interface)
				}
			}
		}
		if t.HasIsis() {
			for _, i := range t.IsisInterfaces() {
				if model.Bool(i.Bfd) && !slices.Contains(bfdOn, i.Interface) {
					bfdOn = append(bfdOn, i.Interface)
				}
			}
		}
		for _, i := range t.RipInterfaces() {
			ripOn = append(ripOn, i.Interface)
		}
		for _, m := range from(vrfOf, ospfOn) {
			out = append(out, m+"meta l4proto 89 accept")
		}
		for _, m := range from(vrfOf, bfdOn) {
			out = append(out, m+"udp dport { 3784, 3785 } accept")
		}
		for _, m := range from(vrfOf, ripOn) {
			out = append(out, m+"udp dport { 520, 521 } accept")
		}
	}
	return out
}
