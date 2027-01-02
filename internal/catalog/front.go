package catalog

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// front is where devices find an app that is in a network of its own: at an
// address of the firewall, which forwards the ports of the app. So policies
// decide about it as about any other traffic, and the app needs no right to the
// network of the firewall.
type front struct {
	// extra is an address just for the app, on iface. Without it, those that the
	// firewall has already count.
	extra netip.Addr
	iface string
	from  []string
	// port stands for the only port of the app when that is taken.
	port int
	host string // where the browser goes, with the port if it is another one
	note string
}

// newFront plans how devices reach a, or returns nil when they use the address of
// the app itself. It changes nothing.
func newFront(c model.Config, a App, r api.InstallRequest, s Surroundings) (*front, error) {
	iface, all := model.Str(r.Interface), model.Bool(r.FirewallAddress)
	e := model.Effective(c) // has addresses in place of names of the address plan
	i, ok := model.FindInterface(e, iface)
	if iface != "" && !ok {
		return nil, fmt.Errorf("there is no interface %q", iface)
	}
	if !all && (iface == "" || joins(i, a.System != nil)) {
		return nil, nil
	}
	if all && iface != "" {
		return nil, errors.New("choose the address of the firewall or an interface for an address of its own, not both")
	}
	if a.System != nil {
		if all {
			return nil, errors.New("a virtual machine has a whole address of its own. Choose the interface whose network it joins instead of the address of the firewall")
		}
		return nil, fmt.Errorf("%s has no IPv4 network where a virtual machine could get an address", iface)
	}
	f := &front{iface: iface, from: model.List(r.From)}
	if all {
		if model.Str(r.Address) != "" {
			return nil, errors.New("the app is at the addresses that the firewall has, so leave the address out")
		}
		if len(f.from) == 0 {
			return nil, errors.New("choose the zones that may open it. The firewall forwards the ports only for them")
		}
	} else {
		zone := zoneOf(c, iface)
		switch {
		case !model.CarriesEthernet(i.Type) || i.Mode == api.InterfaceModeNone || i.Mode != api.InterfaceModeDhcp && len(networks(i)) == 0:
			return nil, fmt.Errorf("%s has no IPv4 network where the app could get an address", iface)
		case zone == "":
			return nil, fmt.Errorf("%s is in no zone, so no policy can let anybody reach the app", iface)
		case model.VrfOf(c)[iface] != "":
			return nil, fmt.Errorf("%s uses a routing table of its own, which does not know the network for apps", iface)
		}
		if len(f.from) == 0 {
			f.from = []string{zone}
		}
		var err error
		if f.extra, err = spare(e, i, model.Str(r.Address), s); err != nil {
			return nil, err
		}
	}
	// Those that the firewall answers itself would be lost to it.
	busy := func(protocol string, port int) string {
		for _, z := range f.from {
			if by := model.Occupied(e, z, f.extra, protocol, port); by != "" {
				return by
			}
		}
		return ""
	}
	for _, p := range a.Ports {
		protocol, ports, _ := strings.Cut(p, "/")
		from, to, err := model.PortRange(ports)
		if err != nil {
			return nil, err
		}
		for n := from; n <= to; n++ {
			by := busy(protocol, n)
			if by == "" {
				continue
			}
			if len(a.Ports) > 1 || from != to {
				return nil, fmt.Errorf("port %d (%s) is already used by %s, and %s cannot do without it. Give the app an address of its own", n, protocol, by, a.Title)
			}
			for f.port = max(n+1, 8080); busy(protocol, f.port) != ""; f.port++ {
			}
			f.note = fmt.Sprintf("Port %d is already used by %s, so the app is at port %d.", n, by, f.port)
		}
	}
	at := f.extra
	for _, z := range f.from {
		for _, n := range zoneInterfaces(c, z) {
			if x, _ := model.FindInterface(e, n); !at.IsValid() {
				at = own(x, s.Own)
			}
		}
	}
	if at.IsValid() {
		f.host = at.String()
		if f.port != 0 {
			f.host += ":" + strconv.Itoa(f.port)
		}
	}
	return f, nil
}

func zoneInterfaces(c model.Config, zone string) []string {
	for _, z := range c.Zones {
		if z.Name == zone {
			return z.Interfaces
		}
	}
	return nil
}

// own is the address that the firewall has on i. live tells those that come from
// a server.
func own(i api.Interface, live func(string) netip.Addr) netip.Addr {
	if a := model.FirstIPv4(i); a.IsValid() || live == nil {
		return a
	}
	return live(i.Name)
}

// spare finds an address on i that nobody has. Where a DHCP server gives the
// firewall its own, only people know which are free.
func spare(c model.Config, i api.Interface, want string, s Surroundings) (netip.Addr, error) {
	if i.Mode != api.InterfaceModeDhcp {
		a, err := free(c, i, want, 1, s)
		if err != nil {
			return netip.Addr{}, err
		}
		if s.Seen(a[0]) {
			return netip.Addr{}, fmt.Errorf("%s is already in use", a[0])
		}
		if !slices.ContainsFunc(networks(i), func(p netip.Prefix) bool {
			return p.Contains(a[0]) && p.Addr() != a[0] && ipset.FromPrefix(p).To != a[0] && p.Masked().Addr() != a[0]
		}) {
			return netip.Addr{}, fmt.Errorf("%s cannot be used in the network of %s", a[0], i.Name)
		}
		return a[0], nil
	}
	if want == "" {
		return netip.Addr{}, fmt.Errorf("%s gets its address from a router, so choose one for the app that this router does not give to others", i.Name)
	}
	a, err := netip.ParseAddr(want)
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", want)
	}
	if s.Seen(a) || own(i, s.Own) == a || slices.Contains(model.List(i.Addresses), a.String()+"/32") {
		return netip.Addr{}, fmt.Errorf("%s is already in use", a)
	}
	if err := s.unused(i.Name, a); err != nil {
		return netip.Addr{}, err
	}
	return a, nil
}

// fill is fill for what the browser or the app needs to know about where the
// app is.
func (f *front) fill(a App, s string, values map[string]string) string {
	if f == nil || f.host == "" {
		return fill(s, values)
	}
	values = withAddress(values, f.host)
	if f.port != 0 {
		s = strings.ReplaceAll(s, "{address}:"+onlyPort(a), "{address}")
	}
	return fill(s, values)
}

func withAddress(values map[string]string, address string) map[string]string {
	out := map[string]string{}
	for k, v := range values {
		out[k] = v
	}
	out["address"] = address
	return out
}

// onlyPort is the port of an app that has just one.
func onlyPort(a App) string {
	_, p, _ := strings.Cut(a.Ports[0], "/")
	return p
}

// place gives the firewall the address of the app, if it has one of its own, and
// returns what the policies need.
func (f *front) place(c *model.Config, a App, name string) (*api.SendTo, *[]string) {
	to := &api.SendTo{Address: &name}
	if f.port != 0 {
		to.Port = model.Ptr(onlyPort(a))
	}
	if !f.extra.IsValid() {
		return to, nil
	}
	answer(c, f.iface, f.extra)
	object := name + frontSuffix
	about := "Where devices open " + a.Title
	if note(c, object, about, f.iface, f.extra) != object {
		c.Addresses = append(c.Addresses, api.Address{Name: object, Type: api.AddressTypeStatic, Description: &about, Values: &[]string{f.extra.String()}})
	}
	return to, &[]string{object}
}

// frontSuffix ends the name of the object with the address where devices find an
// app that is in another network.
const frontSuffix = "-front"

// takeAddress removes an address object and the address of the firewall that it
// stands for.
func takeAddress(c *model.Config, name string) {
	var values []string
	for _, x := range c.Addresses {
		if x.Name == name {
			values = model.List(x.Values)
		}
	}
	for _, x := range model.List(c.Allocations) {
		if x.Name == name {
			values = append(values, x.Address)
		}
	}
	if values == nil {
		return
	}
	c.Addresses = slices.DeleteFunc(slices.Clone(c.Addresses), func(x api.Address) bool { return x.Name == name })
	forget(c, name)
	c.Interfaces = slices.Clone(c.Interfaces)
	for n, x := range c.Interfaces {
		left := slices.DeleteFunc(slices.Clone(model.List(x.Addresses)), func(s string) bool {
			a, ok := strings.CutSuffix(s, "/32")
			return ok && slices.Contains(values, a)
		})
		switch {
		case len(left) == len(model.List(x.Addresses)):
		case len(left) == 0:
			c.Interfaces[n].Addresses = nil
		default:
			c.Interfaces[n].Addresses = &left
		}
	}
}

var webPortRE = regexp.MustCompile(`^(https?)://\{address\}(?::(\d+))?`)

// webPort is the port of the web page of a, or 0.
func webPort(a App) int {
	m := webPortRE.FindStringSubmatch(a.Web)
	if m == nil {
		return 0
	}
	if n, err := strconv.Atoi(m[2]); err == nil {
		return n
	}
	return map[string]int{"http": 80, "https": 443}[m[1]]
}

// forwardedAt finds where the firewall forwards the web page of a at target from,
// as a host with the port if that is another one. c is an effective configuration.
func forwardedAt(c model.Config, a App, target string, live func(string) netip.Addr) (host string, moved bool) {
	web := webPort(a)
	for _, d := range c.DestinationNat {
		if web == 0 || model.Bool(d.Disabled) || d.Target != target || d.Protocol != api.DestinationNatProtocolTcp {
			continue
		}
		port := strconv.Itoa(web)
		if t := model.Str(d.TargetPort); t != "" {
			ports, err := model.ForwardPorts(c, d)
			if t != port || err != nil || len(ports) != 1 {
				continue
			}
			port = ports[0]
		} else if !model.Forwards(c, d, web) {
			continue
		}
		at, _ := netip.ParseAddr(model.Str(d.Address))
		for _, n := range zoneInterfaces(c, d.From) {
			if i, ok := model.FindInterface(c, n); ok && !at.IsValid() {
				at = own(i, live)
			}
		}
		if !at.IsValid() {
			continue
		}
		if port != strconv.Itoa(web) {
			return at.String() + ":" + port, true
		}
		return at.String(), false
	}
	return "", false
}
