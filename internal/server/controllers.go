package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/controllers"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// UseControllers takes what works with controllers of switches and access points.
func (s *Server) UseControllers(m *controllers.Manager) {
	s.Controllers = m
	m.Running = func() (model.Config, bool) {
		c, v := s.engine.Running()
		return model.Effective(c), v.ConfirmBy == nil
	}
	m.Want = wantFrom
}

// ownMACs lists the hardware addresses of this firewall.
func ownMACs() []string {
	var out []string
	all, _ := net.Interfaces()
	for _, i := range all {
		if m := i.HardwareAddr.String(); m != "" && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// lookup finds the address of a controller.
func lookup(x api.Controller) netip.Addr {
	host, _, _ := model.ControllerAddress(x)
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap()
	}
	ctx, done := context.WithTimeout(context.Background(), 2*time.Second)
	defer done()
	if as, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host); err == nil && len(as) > 0 {
		return as[0].Unmap()
	}
	return netip.Addr{}
}

func wantFrom(c model.Config, x api.Controller) controllers.Want {
	w, _, _ := want(c, lookup(x), ownMACs())
	return w
}

// local is a network of the firewall, with the number it has on the cable.
type local struct {
	controllers.Wanted
	iface string
	ports []string // the physical ones below
}

func locals(c model.Config) []local {
	ifaces := map[string]api.Interface{}
	for _, i := range c.Interfaces {
		ifaces[i.Name] = i
	}
	// below finds the ports under an interface, with the VLAN on the way there.
	var below func(name string, depth int) (ports []string, vlan int)
	below = func(name string, depth int) (ports []string, vlan int) {
		i, ok := ifaces[name]
		if !ok || depth > 5 {
			return nil, 0
		}
		switch i.Type {
		case api.InterfaceTypeEthernet:
			return []string{name}, 0
		case api.InterfaceTypeVlan:
			ports, _ = below(model.Str(i.Parent), depth+1)
			return ports, model.Int(i.VlanId)
		case api.InterfaceTypeBond, api.InterfaceTypeBridge:
			for _, m := range model.List(i.Members) {
				p, v := below(m, depth+1)
				ports, vlan = append(ports, p...), max(vlan, v)
			}
		}
		return ports, vlan
	}
	var out []local
	for _, i := range c.Interfaces {
		if i.Mode != api.InterfaceModeStatic || model.FromProvider(i) {
			continue
		}
		ports, vlan := below(i.Name, 0)
		if len(ports) == 0 {
			continue
		}
		n := local{Wanted: controllers.Wanted{Name: i.Name, VLAN: vlan}, iface: i.Name, ports: ports}
		for _, a := range model.List(i.Addresses) {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
				n.Address = p
				break
			}
		}
		n.DHCP = slices.ContainsFunc(c.Dhcp, func(d api.DhcpServer) bool { return d.Interface == i.Name })
		out = append(out, n)
	}
	return out
}

// want tells what the firewall needs from a controller at an address, and
// through which ports and in which zone it is.
func want(c model.Config, at netip.Addr, macs []string) (w controllers.Want, ports []string, zone *api.Zone) {
	w = controllers.Want{Timezone: model.Str(c.System.Timezone), MACs: macs}
	all := locals(c)
	here := slices.IndexFunc(all, func(n local) bool { return at.IsValid() && n.Address.IsValid() && n.Address.Masked().Contains(at) })
	if here >= 0 {
		ports = all[here].ports
		for i := range c.Zones {
			if slices.Contains(c.Zones[i].Interfaces, all[here].iface) {
				zone = &c.Zones[i]
			}
		}
		mine := all[here].Address.Addr().String()
		if zone != nil && slices.Contains(model.List(zone.Access), api.ZoneAccessDns) {
			w.DNS = mine
		}
		if zone != nil && slices.Contains(model.List(zone.Access), api.ZoneAccessNtp) {
			w.Time = mine
		}
	}
	for _, n := range all {
		same := slices.ContainsFunc(n.ports, func(p string) bool { return slices.Contains(ports, p) })
		// A network without a number is only the same one on the same cable.
		if same || here < 0 && n.VLAN > 0 {
			w.Networks = append(w.Networks, n.Wanted)
		}
	}
	return w, ports, zone
}

// ownFinding is a setting of the firewall that the integration needs.
type ownFinding struct {
	api.ControllerFinding
	fix func(*model.Config)
}

func ownFindings(c model.Config, facts controllers.Facts, w controllers.Want, ports []string, zone *api.Zone) []ownFinding {
	var out []ownFinding
	add := func(id, title, now, wanted, why string, fix func(*model.Config)) {
		out = append(out, ownFinding{api.ControllerFinding{Id: id, Side: api.ControllerFindingSideFirewall, Title: title, Now: now, Wanted: wanted, Why: why, Change: fix != nil, Advised: fix != nil}, fix})
	}
	for _, i := range c.Interfaces {
		if i.Type == api.InterfaceTypeEthernet && slices.Contains(ports, i.Name) && !model.Bool(i.Lldp) {
			add("firewall-lldp-"+i.Name, "LLDP on port "+i.Name+" of this firewall", "Off", "On",
				"The firewall and the switch then tell each other who they are and at which port, which the map shows", func(c *model.Config) {
					for k := range c.Interfaces {
						if c.Interfaces[k].Name == i.Name {
							c.Interfaces[k].Lldp = model.Ptr(true)
						}
					}
				})
		}
	}
	if zone != nil {
		access := func(id string, a api.ZoneAccess, title, why string) {
			if !slices.Contains(model.List(zone.Access), a) {
				add(id, title, "Not allowed for zone "+zone.Name, "Allowed", why, func(c *model.Config) {
					for k := range c.Zones {
						if z := &c.Zones[k]; z.Name == zone.Name && !slices.Contains(model.List(z.Access), a) {
							z.Access = model.Ptr(append(slices.Clone(model.List(z.Access)), a))
						}
					}
				})
				// It opens a service to a whole zone, so a person decides.
				out[len(out)-1].Advised = false
			}
		}
		access("firewall-dns", api.ZoneAccessDns, "The equipment may use the DNS service of this firewall", "Switches and access points then find names of your own network. Scan again after the commit to set it on them")
		access("firewall-time", api.ZoneAccessNtp, "The equipment may use the time service of this firewall", "Switches and access points then have the same clock as the firewall. Scan again after the commit to set it on them")
	}
	for _, n := range facts.Networks {
		if n.VLAN == 0 || slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return model.Int(i.VlanId) == n.VLAN }) {
			continue
		}
		add(fmt.Sprintf("unknown-%d", n.VLAN), fmt.Sprintf("VLAN %d (%s) is not on this firewall", n.VLAN, n.Name), "Only the switches know it", "Add a VLAN interface for it, if this firewall is to protect it",
			"Traffic inside that network, and from it to others, does not pass this firewall", nil)
	}
	return out
}

func (s *Server) GetControllers(context.Context, api.GetControllersRequestObject) (api.GetControllersResponseObject, error) {
	c, _ := s.engine.Running()
	return api.GetControllers200JSONResponse(s.Controllers.Status(c)), nil
}

func badGateway(err error) error { return fail(http.StatusBadGateway, "%s", err.Error()) }

// drafted finds a controller in the draft, so that it can be tried before the
// commit.
func (s *Server) drafted(name string) (model.Config, api.Controller, error) {
	raw := s.engine.RawDraft()
	c := model.Effective(raw)
	for _, x := range model.List(raw.Controllers) {
		if x.Name != name {
			continue
		}
		if _, _, ok := model.ControllerAddress(x); !ok {
			return c, x, fail(http.StatusUnprocessableEntity, "%q is not an address, such as 192.168.1.5 or 192.168.1.5:8443", x.Address)
		}
		return c, x, nil
	}
	return c, api.Controller{}, fail(http.StatusNotFound, "There is no controller %q", name)
}

func (s *Server) ScanController(ctx context.Context, r api.ScanControllerRequestObject) (api.ScanControllerResponseObject, error) {
	c, x, err := s.drafted(r.Name)
	if err != nil {
		return nil, err
	}
	print, trusted, err := controllers.Certificate(ctx, x)
	if err != nil {
		return nil, badGateway(err)
	}
	out := api.ScanController200JSONResponse{Trusted: trusted, Certificate: &print, Findings: []api.ControllerFinding{}}
	if !trusted {
		return out, nil
	}
	w, ports, zone := want(c, lookup(x), ownMACs())
	err = s.Controllers.With(ctx, x, w, func(ctx context.Context, l controllers.Link, f controllers.Facts) error {
		found, err := l.Check(ctx, f, w)
		if err != nil {
			return err
		}
		out.Product, out.Version, out.Devices, out.Equipment = &f.Product, &f.Version, model.Ptr(len(f.Clients)), model.Ptr(len(f.Equipment))
		for _, y := range found {
			z := api.ControllerFinding{Id: y.ID, Side: api.ControllerFindingSideController, Title: y.Title, Now: y.Now, Wanted: y.Wanted, Why: y.Why, Change: y.Fix != nil, Advised: y.Fix != nil && !y.Careful}
			if y.Risk != "" {
				z.Risk = &y.Risk
			}
			out.Findings = append(out.Findings, z)
		}
		for _, y := range ownFindings(c, f, w, ports, zone) {
			out.Findings = append(out.Findings, y.ControllerFinding)
		}
		return nil
	})
	if err != nil {
		return nil, badGateway(err)
	}
	for i := range out.Findings {
		if slices.Contains(model.List(x.Skip), out.Findings[i].Id) {
			out.Findings[i].Advised = false
		}
	}
	return out, nil
}

func (s *Server) ChangeController(ctx context.Context, r api.ChangeControllerRequestObject) (api.ChangeControllerResponseObject, error) {
	c, x, err := s.drafted(r.Name)
	if err != nil {
		return nil, err
	}
	w, ports, zone := want(c, lookup(x), ownMACs())
	from(ctx).detail = r.Name + ": " + strings.Join(r.Body.Changes, ", ")
	var there []string
	own := ownFindings(c, controllers.Facts{}, w, ports, zone)
	out := api.ChangeController200JSONResponse{}
	for _, id := range r.Body.Changes {
		if !strings.HasPrefix(id, "firewall-") {
			there = append(there, id)
		}
	}
	if len(there) > 0 {
		done, err := s.Controllers.Change(ctx, x, w, there)
		if err != nil {
			return nil, badGateway(err)
		}
		for _, d := range done {
			y := api.ControllerResult{Id: d.ID, Title: d.Title, Done: d.Err == nil}
			if d.Err != nil {
				y.Error = model.Ptr(sentence(d.Err.Error()))
			}
			out = append(out, y)
		}
	}
	own = slices.DeleteFunc(own, func(f ownFinding) bool { return f.fix == nil || !slices.Contains(r.Body.Changes, f.Id) })
	if len(own) > 0 {
		draft := s.engine.Draft()
		next := s.engine.RawDraft()
		for _, f := range own {
			f.fix(&next)
		}
		detail := from(ctx).detail
		_, err := s.engine.SetDraft(draft.Revision, next, s.guards(ctx)...)
		from(ctx).detail = detail
		for _, f := range own {
			y := api.ControllerResult{Id: f.Id, Title: f.Title, Done: err == nil}
			if err != nil {
				y.Error = model.Ptr(sentence(err.Error()))
			}
			out = append(out, y)
		}
	}
	return out, nil
}

// linked finds a controller that is in force.
func (s *Server) linked(name string) (api.Controller, controllers.Want, error) {
	c, _ := s.engine.Running()
	for _, x := range model.List(c.Controllers) {
		if x.Name == name && !model.Bool(x.Disabled) {
			return x, wantFrom(model.Effective(c), x), nil
		}
	}
	return api.Controller{}, controllers.Want{}, fail(http.StatusNotFound, "There is no controller %q in the running configuration", name)
}

func (s *Server) SetSwitchPort(ctx context.Context, r api.SetSwitchPortRequestObject) (api.SetSwitchPortResponseObject, error) {
	x, w, err := s.linked(r.Name)
	if err != nil {
		return nil, err
	}
	from(ctx).detail = fmt.Sprintf("%s: port %s of %s to VLAN %d", r.Name, r.Body.Port, r.Body.Equipment, r.Body.Vlan)
	if err := s.Controllers.SetPort(ctx, x, w, r.Body.Equipment, r.Body.Port, r.Body.Vlan); err != nil {
		return nil, badGateway(err)
	}
	return api.SetSwitchPort204Response{}, nil
}

func (s *Server) SetWifiNetwork(ctx context.Context, r api.SetWifiNetworkRequestObject) (api.SetWifiNetworkResponseObject, error) {
	x, w, err := s.linked(r.Name)
	if err != nil {
		return nil, err
	}
	from(ctx).detail = fmt.Sprintf("%s: Wi-Fi network %s to VLAN %d", r.Name, r.Body.Wifi, r.Body.Vlan)
	if err := s.Controllers.SetWifi(ctx, x, w, r.Body.Wifi, r.Body.Vlan); err != nil {
		return nil, badGateway(err)
	}
	return api.SetWifiNetwork204Response{}, nil
}

func (s *Server) SwitchControllerInterface(ctx context.Context, r api.SwitchControllerInterfaceRequestObject) (api.SwitchControllerInterfaceResponseObject, error) {
	x, w, err := s.linked(r.Name)
	if err != nil {
		return nil, err
	}
	from(ctx).detail = fmt.Sprintf("%s: interface %s %s", r.Name, r.Body.Interface, map[bool]string{true: "on", false: "off"}[r.Body.Enabled])
	if err := s.Controllers.Switch(ctx, x, w, r.Body.Interface, r.Body.Enabled); err != nil {
		return nil, badGateway(err)
	}
	return api.SwitchControllerInterface204Response{}, nil
}

func (s *Server) RebootControllerDevice(ctx context.Context, r api.RebootControllerDeviceRequestObject) (api.RebootControllerDeviceResponseObject, error) {
	x, w, err := s.linked(r.Name)
	if err != nil {
		return nil, err
	}
	device := model.Str(r.Body.Device)
	from(ctx).detail = strings.TrimSpace(fmt.Sprintf("%s: restart %s", r.Name, device))
	if err := s.Controllers.Restart(ctx, x, w, device); err != nil {
		return nil, badGateway(err)
	}
	return api.RebootControllerDevice204Response{}, nil
}

// placed adds where devices are connected, and devices that only a controller
// knows, because they never use the firewall.
// at tells on which interface an address is, and in which zone.
func placed(list []api.DeviceStatus, places map[string]controllers.Place, own []string, at func(address string) (iface, zone string)) []api.DeviceStatus {
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	link := func(p controllers.Place) *api.DeviceLink {
		return &api.DeviceLink{Controller: p.Controller, Equipment: text(p.Equipment), EquipmentMac: text(p.EquipmentMAC), Port: text(p.Port), Wifi: text(p.Wifi)}
	}
	known := map[string]bool{}
	for i := range list {
		m := model.Str(list[i].Mac)
		known[m] = true
		if p, ok := places[m]; ok {
			list[i].Link = link(p)
			if list[i].Name == nil {
				list[i].Name = text(p.Name)
			}
		}
	}
	var more []string
	for m := range places {
		if !known[m] && !slices.Contains(own, m) {
			more = append(more, m)
		}
	}
	slices.Sort(more)
	for _, m := range more {
		p := places[m]
		x := api.DeviceStatus{Mac: &m, Addresses: []string{}, Name: text(p.Name), Connected: model.Ptr(true), Link: link(p)}
		if p.Address != "" {
			x.Addresses = append(x.Addresses, p.Address)
			iface, zone := at(p.Address)
			x.Interface, x.Zone = text(iface), text(zone)
		}
		list = append(list, x)
	}
	return list
}
