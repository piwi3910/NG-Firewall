package server

import (
	"cmp"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/diag"
	"github.com/piwi3910/NG-Firewall/internal/discover"
	"github.com/piwi3910/NG-Firewall/internal/identity"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
	"github.com/piwi3910/NG-Firewall/internal/traffic"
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
	m.Inside = inside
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
	return api.GetDevices200JSONResponse(placed(list, s.Controllers.Places(), ownMACs())), nil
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
	zones := map[string]string{}
	for _, z := range c.Zones {
		for _, i := range z.Interfaces {
			zones[i] = z.Name
		}
	}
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
	in := inside(c)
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

func (s *Server) GetNetworkMap(ctx context.Context, _ api.GetNetworkMapRequestObject) (api.GetNetworkMapResponseObject, error) {
	c := s.engine.Effective()
	equipment := map[string][]string{}
	if r, err := s.GetLinkNeighbors(ctx, api.GetLinkNeighborsRequestObject{}); err == nil {
		for _, n := range r.(api.GetLinkNeighbors200JSONResponse) {
			if x := cmp.Or(model.Str(n.System), model.Str(n.Address)); x != "" {
				equipment[n.Interface] = append(equipment[n.Interface], x)
			}
		}
	}
	return api.GetNetworkMap200JSONResponse(networkMap(c, inside(c), equipment, s.defaultInterfaces(ctx))), nil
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

func networkMap(c model.Config, in []diag.Inside, equipment map[string][]string, out []string) api.NetworkMap {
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
		switch {
		case outward[i.Name]:
			m.Lines = append(m.Lines, x)
		case slices.ContainsFunc(in, func(n diag.Inside) bool { return n.Interface == i.Name }):
			m.Networks = append(m.Networks, x)
		}
	}
	return m
}
