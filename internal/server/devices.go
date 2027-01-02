package server

import (
	"cmp"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/controllers"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/discover"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

// neighbour is a device that the kernel knows on a connected network.
type neighbour struct {
	Dst    string   `json:"dst"`
	Dev    string   `json:"dev"`
	Lladdr string   `json:"lladdr"`
	State  []string `json:"state"`
}

func neighbours(ctx context.Context) ([]neighbour, error) {
	b, err := exec.CommandContext(ctx, "ip", "-j", "neigh", "show").Output()
	if err != nil {
		return nil, fail(503, "The network does not answer")
	}
	var seen []neighbour
	if len(strings.TrimSpace(string(b))) > 0 {
		if err := json.Unmarshal(b, &seen); err != nil {
			return nil, err
		}
	}
	return seen, nil
}

// hardware maps the addresses of connected devices to their hardware addresses.
func hardware(ctx context.Context) map[string]string {
	out := map[string]string{}
	seen, _ := neighbours(ctx)
	for _, n := range seen {
		if m, err := net.ParseMAC(n.Lladdr); err == nil && !slices.Contains(n.State, "FAILED") {
			out[n.Dst] = m.String()
		}
	}
	return out
}

// UseDiscovery takes what finds devices.
func (s *Server) UseDiscovery(m *discover.Manager) {
	s.Discovery = m
	s.engine.Objects().Found = func() []objects.Found {
		var out []objects.Found
		for _, d := range m.List() {
			out = append(out, objects.Found{MAC: d.MAC, Kind: d.Kind, System: d.System})
		}
		return out
	}
	m.Inside = searched
	m.Neighbours = func(ctx context.Context) ([]discover.Neighbour, error) {
		seen, err := neighbours(ctx)
		var out []discover.Neighbour
		for _, n := range seen {
			if !slices.Contains(n.State, "FAILED") && !slices.Contains(n.State, "INCOMPLETE") {
				out = append(out, discover.Neighbour{Address: n.Dst, Interface: n.Dev, MAC: n.Lladdr, Alive: slices.Contains(n.State, "REACHABLE")})
			}
		}
		return out, err
	}
	m.Names = func() map[string]string {
		out := map[string]string{}
		ls, _ := leases()
		for _, l := range ls {
			if mac, err := net.ParseMAC(l.Mac); err == nil && l.Hostname != nil {
				out[mac.String()] = *l.Hostname
			}
		}
		return out
	}
}

func (s *Server) SearchDevices(context.Context, api.SearchDevicesRequestObject) (api.SearchDevicesResponseObject, error) {
	if d := s.engine.Effective().DeviceDetection; d != nil && (model.Bool(d.Disabled) || model.Bool(d.ListenOnly)) {
		return nil, fail(http.StatusConflict, "The settings of device detection do not allow a search")
	}
	s.Discovery.Search()
	return api.SearchDevices202Response{}, nil
}

func (s *Server) GetDevices(context.Context, api.GetDevicesRequestObject) (api.GetDevicesResponseObject, error) {
	c := s.engine.Effective()
	list := devices(c, s.Discovery.List(), s.engine.Identities().All(c))
	return api.GetDevices200JSONResponse(placed(list, s.Controllers.Places(), ownMACs(), located(c))), nil
}

// devices adds what the configuration and sign-ins say about the devices that
// were found, and users that are not on a network here, such as with VPN.
func devices(c model.Config, found []discover.Device, known []identity.Known) []api.DeviceStatus {
	given := map[string]string{}
	for _, d := range c.Dhcp {
		for _, r := range model.List(d.Reservations) {
			if mac, err := net.ParseMAC(r.Mac); err == nil {
				given[mac.String()] = r.Name
			}
		}
	}
	zones := zonesOf(c)
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	list := []api.DeviceStatus{}
	byAddr := map[string]int{}
	for _, d := range found {
		x := api.DeviceStatus{Mac: &d.MAC, Addresses: d.Addresses, Interface: &d.Interface, Zone: text(zones[d.Interface]), Hostname: text(d.Hostname),
			Name: text(cmp.Or(given[d.MAC], d.Hostname, d.Name)), Maker: text(d.Maker), Model: text(d.Model), Connected: &d.Connected, FirstSeen: &d.First, LastSeen: &d.Last}
		// A friendly name beats one that a program made up.
		if d.Name != "" && given[d.MAC] == "" && (d.Hostname == "" || strings.Contains(d.Name, " ")) {
			x.Name = &d.Name
		}
		kind, system := d.Kind, d.System
		var in []string
		if d.Private {
			x.PrivateAddress = &d.Private
		}
		if x.Addresses == nil {
			x.Addresses = []string{}
		}
		if k, ok := givenDevice(c, d); ok {
			x.Device, x.Name = &k.Name, &k.Name
			kind, system = objects.As(k, objects.Found{Kind: d.Kind, System: d.System})
			if kind != d.Kind && d.Kind != "" {
				x.DetectedKind = &d.Kind
			}
			if system != d.System && d.System != "" {
				x.DetectedSystem = &d.System
			}
			if model.Str(k.User) != "" {
				x.User, x.Source = k.User, model.Ptr("device")
			}
			for _, a := range c.Addresses {
				if a.Type == api.AddressTypeDevice && slices.Contains(model.List(a.Devices), k.Name) {
					in = append(in, a.Name)
				}
			}
		}
		if kind != "" {
			x.Kind = &kind
		}
		if system != "" {
			x.System = &system
		}
		for _, a := range c.Addresses {
			if objects.Fits(a, kind, system) && !slices.Contains(in, a.Name) {
				in = append(in, a.Name)
			}
		}
		if len(in) > 0 {
			x.Objects = &in
		}
		for _, a := range x.Addresses {
			if n, ok := byAddr[a]; !ok || d.Connected && !model.Bool(list[n].Connected) {
				byAddr[a] = len(list)
			}
		}
		list = append(list, x)
	}
	for _, k := range known {
		a := k.Addr.String()
		if n, ok := byAddr[a]; ok {
			if list[n].User == nil {
				list[n].User, list[n].Source = &k.User, &k.Source
			}
			continue
		}
		byAddr[a] = len(list)
		x := api.DeviceStatus{Addresses: []string{a}, User: &k.User, Source: &k.Source, Name: &k.User}
		for _, d := range c.Devices {
			if slices.Contains(model.List(d.Addresses), a) {
				x.Device, x.Name = &d.Name, &d.Name
			}
		}
		list = append(list, x)
	}
	slices.SortStableFunc(list, func(a, b api.DeviceStatus) int {
		return strings.Compare(model.Str(a.Interface), model.Str(b.Interface))
	})
	return list
}

// givenDevice finds a device in the configuration. Its hardware address tells more
// than an IP address: a device can be on several networks, and an address can
// have belonged to another one before.
func givenDevice(c model.Config, d discover.Device) (api.Device, bool) {
	i := slices.IndexFunc(c.Devices, func(k api.Device) bool { return slices.Contains(model.MACs(k), d.MAC) })
	if i < 0 {
		i = slices.IndexFunc(c.Devices, func(k api.Device) bool {
			return slices.ContainsFunc(model.List(k.Addresses), func(a string) bool { return slices.Contains(d.Addresses, a) })
		})
	}
	if i < 0 {
		return api.Device{}, false
	}
	return c.Devices[i], true
}

func (s *Server) GetDeviceFlows(ctx context.Context, r api.GetDeviceFlowsRequestObject) (api.GetDeviceFlowsResponseObject, error) {
	c := s.engine.Effective()
	mine := map[netip.Addr]bool{}
	names := map[netip.Addr]*api.DeviceStatus{}
	mac := ""
	if a, err := netip.ParseAddr(r.Params.Device); err == nil {
		mine[a] = true
	} else if m, err := net.ParseMAC(r.Params.Device); err == nil {
		mac = m.String()
	} else {
		return nil, fail(http.StatusUnprocessableEntity, "%q is not a hardware address or IP address", r.Params.Device)
	}
	for _, d := range devices(c, s.Discovery.List(), s.engine.Identities().All(c)) {
		for _, x := range d.Addresses {
			a, err := netip.ParseAddr(x)
			if err != nil {
				continue
			}
			names[a] = &d
			if mac != "" && model.Str(d.Mac) == mac {
				mine[a] = true
			}
		}
	}
	in := searched(c)
	streams := s.network.devices.Streams(in, func(a netip.Addr) bool { return mine[a] })
	return api.GetDeviceFlows200JSONResponse(deviceFlows(streams, mine, names, func(x diag.Stream) (string, string, string, string) {
		return s.Traffic.Owner(traffic.Conn{Protocol: x.Protocol, Source: x.Source.String(), Dest: x.Dest.String(), SrcPort: x.SrcPort, DstPort: x.DstPort})
	}, func(a netip.Addr) string {
		for _, i := range in {
			if i.Network.Contains(a) {
				return i.Interface
			}
		}
		return ""
	})), nil
}

// deviceFlows joins connections with the same other side and purpose.
func deviceFlows(streams []diag.Stream, mine map[netip.Addr]bool, names map[netip.Addr]*api.DeviceStatus, owner func(diag.Stream) (policy, in, out, app string), at func(netip.Addr) string) []api.DeviceFlow {
	type key struct {
		peer     netip.Addr
		protocol string
		port     int
		app      string
	}
	joined := map[key]*api.DeviceFlow{}
	for _, x := range streams {
		policy, in, out, app := owner(x)
		peer, send, receive, far := x.Dest, x.Sent, x.Received, out
		if mine[x.Source] {
			if names[x.Target] != nil {
				peer = x.Target // behind a port forward
			}
		} else {
			peer, send, receive, far = x.Source, x.Received, x.Sent, in
		}
		k := key{peer, x.Protocol, x.DstPort, app}
		f := joined[k]
		if f == nil {
			f = &api.DeviceFlow{Peer: peer.String(), Protocol: x.Protocol}
			joined[k] = f
			if x.DstPort != 0 {
				f.Port = &x.DstPort
			}
			if app != "" {
				f.App = &app
			}
			if d := names[peer]; d != nil {
				f.PeerName, f.PeerMac = d.Name, d.Mac
			}
			if far = cmp.Or(far, at(peer)); far != "" {
				f.Interface = &far
			}
		}
		if policy != "" {
			f.Policy = &policy
		}
		f.Connections++
		f.SendBitsPerSecond += send
		f.ReceiveBitsPerSecond += receive
	}
	out := []api.DeviceFlow{}
	for _, f := range joined {
		out = append(out, *f)
	}
	slices.SortFunc(out, func(a, b api.DeviceFlow) int {
		return cmp.Or(cmp.Compare(b.SendBitsPerSecond+b.ReceiveBitsPerSecond, a.SendBitsPerSecond+a.ReceiveBitsPerSecond), strings.Compare(a.Peer, b.Peer), cmp.Compare(model.Int(a.Port), model.Int(b.Port)))
	})
	return out[:min(len(out), 100)]
}

// located finds the interface whose network has an address, and its zone.
func located(c model.Config) func(string) (string, string) {
	nets := addressed(c, func(api.Interface) bool { return true })
	zones := zonesOf(c)
	return func(s string) (string, string) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return "", ""
		}
		best := -1
		for k, n := range nets {
			if n.Network.Contains(a) && (best < 0 || n.Network.Bits() > nets[best].Network.Bits()) {
				best = k
			}
		}
		if best < 0 {
			return "", ""
		}
		return nets[best].Interface, zones[nets[best].Interface]
	}
}

func zonesOf(c model.Config) map[string]string {
	out := map[string]string{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			out[i] = z.Name
		}
	}
	return out
}

// shared finds networks behind another router, where the firewall itself is
// one of the devices, such as while it is tried out at home. They lead to the
// internet and have devices of the same people. What tells them from the
// network of a provider is a private address, and a zone that may manage the
// firewall.
func shared(c model.Config) []diag.Inside {
	managed := review.Managed(c)
	for _, z := range c.Zones {
		if slices.ContainsFunc(model.List(z.Access), func(a api.ZoneAccess) bool { return a == api.ZoneAccessHttps || a == api.ZoneAccessSsh }) {
			for _, i := range z.Interfaces {
				managed[i] = [2]review.Way{review.Open}
			}
		}
	}
	in := inside(c)
	nets := addressed(c, func(i api.Interface) bool {
		_, ok := managed[i.Name]
		return ok && model.CarriesEthernet(i.Type)
	})
	return slices.DeleteFunc(nets, func(n diag.Inside) bool {
		return !n.Own.IsPrivate() || slices.ContainsFunc(in, func(i diag.Inside) bool { return i.Interface == n.Interface })
	})
}

// searched lists the networks to look for devices on.
func searched(c model.Config) []diag.Inside { return append(inside(c), shared(c)...) }

// portsBelow lists the physical ports that an interface uses.
func portsBelow(c model.Config, name string) []string {
	var out []string
	var walk func(name string, depth int)
	walk = func(name string, depth int) {
		i, ok := model.FindInterface(c, name)
		if !ok || depth > 5 {
			return
		}
		switch i.Type {
		case api.InterfaceTypeEthernet:
			if !slices.Contains(out, name) {
				out = append(out, name)
			}
		case api.InterfaceTypeVlan:
			walk(model.Str(i.Parent), depth+1)
		case api.InterfaceTypeBond, api.InterfaceTypeBridge:
			for _, m := range model.List(i.Members) {
				walk(m, depth+1)
			}
		}
	}
	walk(name, 0)
	return out
}

func (s *Server) GetNetworkMap(ctx context.Context, _ api.GetNetworkMapRequestObject) (api.GetNetworkMapResponseObject, error) {
	c := s.engine.Effective()
	var near []api.LinkNeighbor
	if r, err := s.GetLinkNeighbors(ctx, api.GetLinkNeighborsRequestObject{}); err == nil {
		near = r.(api.GetLinkNeighbors200JSONResponse)
	}
	equipment := map[string][]string{}
	for _, n := range near {
		if x := cmp.Or(model.Str(n.System), model.Str(n.Address)); x != "" {
			equipment[n.Interface] = append(equipment[n.Interface], x)
		}
	}
	var all []controllers.Named
	if s.Controllers != nil {
		all = s.Controllers.All()
	}
	m := networkMap(c, searched(c), known(c, all), equipment, s.defaultInterfaces(ctx))
	m.Ports, m.Equipment = wired(c, m.Networks, near, all)
	return api.GetNetworkMap200JSONResponse(m), nil
}

// known lists the networks in which a controller has equipment.
func known(c model.Config, all []controllers.Named) []string {
	at := located(c)
	var out []string
	for _, f := range all {
		for _, e := range f.Equipment {
			if i, _ := at(e.Address); i != "" && !slices.Contains(out, i) {
				out = append(out, i)
			}
		}
	}
	return out
}

// wired puts the equipment in its place below the ports of the firewall.
func wired(c model.Config, networks []api.MapInterface, near []api.LinkNeighbor, all []controllers.Named) ([]api.MapPort, []api.MapEquipment) {
	ports, equipment := []api.MapPort{}, []api.MapEquipment{}
	var roots []controllers.Root
	at := func(name string) int {
		i := slices.IndexFunc(ports, func(p api.MapPort) bool { return p.Port == name })
		if i >= 0 {
			return i
		}
		x := api.MapPort{Port: name, Interfaces: []string{}}
		r := controllers.Root{Port: name}
		if k, ok := model.FindInterface(c, name); ok {
			x.Lldp = model.Bool(k.Lldp)
		}
		if dev, err := net.InterfaceByName(name); err == nil {
			x.Up = dev.Flags&net.FlagUp != 0 && dev.Flags&net.FlagRunning != 0
			r.MACs = append(r.MACs, dev.HardwareAddr.String())
		}
		for _, n := range near {
			if n.Interface == name {
				y := controllers.Neighbour{Name: model.Str(n.System), FarPort: cmp.Or(model.Str(n.Port), model.Str(n.PortDescription)), Kind: controllers.KindOf(model.List(n.Kinds))}
				if m, err := net.ParseMAC(model.Str(n.Address)); err == nil {
					y.MAC = m.String()
				}
				// Many switches give a port a hardware address, and describe it in words.
				if _, err := net.ParseMAC(y.FarPort); err == nil {
					y.FarPort = model.Str(n.PortDescription)
				}
				r.Neighbours = append(r.Neighbours, y)
			}
		}
		ports, roots = append(ports, x), append(roots, r)
		return len(ports) - 1
	}
	for _, n := range networks {
		for _, p := range portsBelow(c, n.Interface) {
			i := at(p)
			ports[i].Interfaces = append(ports[i].Interfaces, n.Interface)
			if dev, err := net.InterfaceByName(n.Interface); err == nil {
				if m := dev.HardwareAddr.String(); m != "" && !slices.Contains(roots[i].MACs, m) {
					roots[i].MACs = append(roots[i].MACs, m)
				}
			}
			for _, a := range n.Networks {
				if p, err := netip.ParsePrefix(a); err == nil {
					roots[i].Networks = append(roots[i].Networks, p.Masked())
				}
			}
		}
	}
	hostname, _ := os.Hostname()
	for _, n := range controllers.Topology(all, roots, hostname) {
		x := api.MapEquipment{Id: n.ID, Name: n.Name, Kind: api.MapEquipmentKind(n.Kind), Model: orNone(n.Model), Address: orNone(n.Address), Up: n.Up, Sure: n.Sure, Controller: orNone(n.Controller),
			Root: orNone(n.Root), Above: orNone(n.Above), AbovePort: orNone(n.AbovePort), Port: orNone(n.Port), Wireless: yes(n.Wireless), Devices: n.Devices}
		if x.Devices == nil {
			x.Devices = []string{}
		}
		equipment = append(equipment, x)
	}
	return ports, equipment
}

// defaultInterfaces lists the interfaces of the default routes in force.
func (s *Server) defaultInterfaces(ctx context.Context) []string {
	var out []string
	for _, family := range []string{"-4", "-6"} {
		b, err := exec.CommandContext(ctx, "ip", "-j", family, "route", "show", "table", "all", "default").Output()
		if err != nil || len(strings.TrimSpace(string(b))) == 0 {
			continue
		}
		var rs []struct {
			Type     string
			Dev      string
			Nexthops []struct{ Dev string }
		}
		if json.Unmarshal(b, &rs) != nil {
			continue
		}
		for _, r := range rs {
			if r.Type != "" && r.Type != "unicast" {
				continue
			}
			out = append(out, r.Dev)
			for _, h := range r.Nexthops {
				out = append(out, h.Dev)
			}
		}
	}
	return out
}

// networkMap sorts the interfaces. Those in known have equipment of a controller.
func networkMap(c model.Config, in []diag.Inside, known []string, equipment map[string][]string, out []string) api.NetworkMap {
	m := api.NetworkMap{Lines: []api.MapInterface{}, Networks: []api.MapInterface{}}
	outward := map[string]bool{}
	for _, i := range c.Interfaces {
		// A provider decides about it, or a default route or SD-WAN uses it.
		outward[i.Name] = slices.Contains(out, i.Name) || model.DialsUp(i.Type)
	}
	if c.Sdwan != nil {
		for _, l := range model.List(c.Sdwan.Lines) {
			outward[l.Interface] = true
		}
	}
	for _, i := range c.Interfaces {
		dev, err := net.InterfaceByName(i.Name)
		x := api.MapInterface{Interface: i.Name, Type: model.Ptr(string(i.Type)), Description: i.Description, VlanId: i.VlanId, Up: err == nil && dev.Flags&net.FlagUp != 0 && dev.Flags&net.FlagRunning != 0, Networks: []string{}}
		if err == nil {
			as, _ := dev.Addrs()
			for _, a := range as {
				if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLinkLocalUnicast() {
					x.Networks = append(x.Networks, a.String())
				}
			}
		}
		for _, z := range c.Zones {
			if slices.Contains(z.Interfaces, i.Name) {
				x.Zone = &z.Name
			}
		}
		// What is at the port below is also behind the VLAN on it.
		below := append([]string{i.Name, model.Str(i.Parent)}, model.List(i.Members)...)
		var eq []string
		for _, b := range below {
			eq = append(eq, equipment[b]...)
		}
		if len(eq) > 0 {
			x.Equipment = &eq
		}
		if outward[i.Name] {
			m.Lines = append(m.Lines, x)
		}
		if slices.ContainsFunc(in, func(n diag.Inside) bool { return n.Interface == i.Name }) || slices.Contains(known, i.Name) {
			m.Networks = append(m.Networks, x)
		}
	}
	return m
}
