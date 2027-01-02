package controllers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// meraki uses the Dashboard API of Cisco Meraki. Its switches know every VLAN.
// What a VLAN needs is a port that carries it.
type meraki struct {
	*caller
	org, network, timezone string
}

func openMeraki(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	call.header.Set("Authorization", "Bearer "+model.Str(c.Key))
	call.base += "/api/v1"
	m := &meraki{caller: call}
	type network struct {
		ID       string `json:"id"`
		Org      string `json:"organizationId"`
		Name     string `json:"name"`
		TimeZone string `json:"timeZone"`
	}
	var orgs []struct {
		ID string `json:"id"`
	}
	if err := call.do(ctx, http.MethodGet, "/organizations", nil, &orgs); refused(err, 401, 403) {
		return nil, errors.New("Meraki refused the API key")
	} else if err != nil {
		return nil, err
	}
	var all []network
	for _, o := range orgs {
		var some []network
		if err := call.do(ctx, http.MethodGet, "/organizations/"+url.PathEscape(o.ID)+"/networks?perPage=1000", nil, &some); err != nil && !refused(err, 403, 404) {
			return nil, err
		}
		for i := range some {
			some[i].Org = o.ID
		}
		all = append(all, some...)
	}
	n, err := pick(all, model.Str(c.Site), func(n network) string { return n.Name })
	if err != nil {
		return nil, err
	}
	m.org, m.network, m.timezone = n.Org, n.ID, n.TimeZone
	return m, nil
}

func (m *meraki) Close() { m.close() }

func (m *meraki) at(path string) string { return "/networks/" + url.PathEscape(m.network) + path }

type merakiPort struct {
	ID      string `json:"portId"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	VLAN    int    `json:"vlan"`
	Allowed string `json:"allowedVlans"`
	Enabled *bool  `json:"enabled"`
	up      bool
	uplink  bool
}

func (m *meraki) ports(ctx context.Context, serial string) ([]merakiPort, error) {
	at := "/devices/" + url.PathEscape(serial) + "/switch/ports"
	var out []merakiPort
	if err := m.do(ctx, http.MethodGet, at, nil, &out); err != nil {
		return nil, err
	}
	var states []struct {
		ID     string `json:"portId"`
		Status string `json:"status"`
		Uplink bool   `json:"isUplink"`
	}
	if err := m.do(ctx, http.MethodGet, at+"/statuses?timespan=900", nil, &states); err != nil {
		return nil, err
	}
	for _, s := range states {
		if i := slices.IndexFunc(out, func(p merakiPort) bool { return p.ID == s.ID }); i >= 0 {
			out[i].up, out[i].uplink = s.Status == "Connected", s.Uplink
		}
	}
	return out, nil
}

type merakiDevice struct {
	Serial   string `json:"serial"`
	Name     string `json:"name"`
	MAC      string `json:"mac"`
	Model    string `json:"model"`
	Address  string `json:"lanIp"`
	Firmware string `json:"firmware"`
	Kind     string `json:"productType"`
}

func (m *meraki) devices(ctx context.Context) ([]merakiDevice, error) {
	var out []merakiDevice
	return out, m.do(ctx, http.MethodGet, "/organizations/"+url.PathEscape(m.org)+"/devices?perPage=1000&networkIds[]="+url.QueryEscape(m.network), nil, &out)
}

type merakiClient struct {
	ID     string `json:"id"`
	MAC    string `json:"mac"`
	Name   string `json:"description"`
	IP     string `json:"ip"`
	Device string `json:"recentDeviceMac"`
	Port   string `json:"switchport"`
	SSID   string `json:"ssid"`
	Status string `json:"status"`
}

func (m *meraki) clients(ctx context.Context) ([]merakiClient, error) {
	var out []merakiClient
	return out, m.do(ctx, http.MethodGet, m.at("/clients?perPage=5000&timespan=1800"), nil, &out)
}

type merakiWifi struct {
	Number  int    `json:"number"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Mode    string `json:"ipAssignmentMode"`
	Tagged  bool   `json:"useVlanTagging"`
	VLAN    int    `json:"defaultVlanId"`
}

func (w merakiWifi) used() bool { return w.Enabled || !strings.HasPrefix(w.Name, "Unconfigured SSID") }

// neighbours reads the links that Meraki knows from LLDP and CDP.
func (m *meraki) neighbours(ctx context.Context) ([]Neighbour, error) {
	type seen struct {
		Port    string `json:"portId"`
		Name    string `json:"systemName"`
		Cap     any    `json:"systemCapabilities"`
		Chassis string `json:"chassisId"`
	}
	type both struct {
		LLDP *seen `json:"lldp"`
		CDP  *seen `json:"cdp"`
	}
	var in struct {
		Nodes []struct {
			ID         string `json:"derivedId"`
			MAC        string `json:"mac"`
			Type       string `json:"type"`
			Discovered both   `json:"discovered"`
		} `json:"nodes"`
		Links []struct {
			Ends []struct {
				Node struct {
					ID string `json:"derivedId"`
				} `json:"node"`
				Discovered both `json:"discovered"`
			} `json:"ends"`
		} `json:"links"`
	}
	if err := m.do(ctx, http.MethodGet, m.at("/topology/linkLayer"), nil, &in); err != nil {
		return nil, err
	}
	at := map[string]int{}
	for i, n := range in.Nodes {
		at[n.ID] = i
	}
	port := func(b both) string {
		if b.LLDP != nil && b.LLDP.Port != "" {
			return b.LLDP.Port
		} else if b.CDP != nil {
			return strings.TrimPrefix(b.CDP.Port, "Port ")
		}
		return ""
	}
	var out []Neighbour
	for _, l := range in.Links {
		if len(l.Ends) != 2 {
			continue
		}
		a, b := l.Ends[0], l.Ends[1]
		i, ok := at[a.Node.ID]
		j, ok2 := at[b.Node.ID]
		if !ok || !ok2 {
			continue
		}
		if in.Nodes[i].Type != "device" {
			a, b, i, j = b, a, j, i
		}
		far := in.Nodes[j]
		x := Neighbour{Equipment: mac(in.Nodes[i].MAC), Port: port(a.Discovered), MAC: mac(far.MAC), FarPort: port(b.Discovered)}
		if d := far.Discovered.LLDP; d != nil {
			x.Name, x.Kind = d.Name, kindOf(fmt.Sprint(d.Cap))
			x.MAC = cmp.Or(x.MAC, mac(d.Chassis))
		}
		if in.Nodes[i].Type == "device" && x.Equipment != "" {
			out = append(out, x)
		}
	}
	return out, nil
}

func (m *meraki) wifi(ctx context.Context) ([]merakiWifi, error) {
	var out []merakiWifi
	err := m.do(ctx, http.MethodGet, m.at("/wireless/ssids"), nil, &out)
	if refused(err, 400, 404) {
		return nil, nil // a network without access points
	}
	return out, err
}

func (m *meraki) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "Cisco Meraki"}
	devices, err := m.devices(ctx)
	if err != nil {
		return f, err
	}
	var states []struct {
		Serial string `json:"serial"`
		Status string `json:"status"`
	}
	if err := m.do(ctx, http.MethodGet, "/organizations/"+url.PathEscape(m.org)+"/devices/availabilities?perPage=1000&networkIds[]="+url.QueryEscape(m.network), nil, &states); err != nil {
		return f, err
	}
	up := map[string]bool{}
	for _, s := range states {
		up[s.Serial] = s.Status == "online" || s.Status == "alerting"
	}
	var used []int
	var lists []string
	for _, d := range devices {
		e := Equipment{id: d.Serial, CanRestart: true, MAC: mac(d.MAC), Name: or(d.Name, d.MAC), Model: d.Model, Address: d.Address, Version: d.Firmware, Up: up[d.Serial], Kind: api.ControllerEquipmentKindOther}
		switch d.Kind {
		case "switch":
			e.Kind = api.ControllerEquipmentKindSwitch
			ports, err := m.ports(ctx, d.Serial)
			if err != nil {
				return f, err
			}
			for _, p := range ports {
				x := Port{ID: p.ID, Name: p.Name, Up: p.up, Uplink: p.uplink || p.Type != "access", Leads: p.uplink, CanSwitch: true, Enabled: p.Enabled == nil || *p.Enabled}
				if p.VLAN > 1 {
					x.VLAN = p.VLAN
				}
				if p.Type == "trunk" {
					lists = append(lists, p.Allowed)
				}
				used = append(used, p.VLAN)
				e.Ports = append(e.Ports, x)
			}
		case "wireless":
			e.Kind = api.ControllerEquipmentKindAccessPoint
		case "appliance":
			e.Kind = api.ControllerEquipmentKindGateway
			more, err := m.appliance(ctx, e.MAC)
			if err != nil {
				return f, err
			}
			f.Interfaces = append(f.Interfaces, more...)
		}
		f.Equipment = append(f.Equipment, e)
	}
	wifi, err := m.wifi(ctx)
	if err != nil {
		return f, err
	}
	for _, w := range wifi {
		if !w.used() {
			continue
		}
		x := Wifi{ID: strconv.Itoa(w.Number), Name: w.Name, Enabled: w.Enabled}
		if w.Tagged {
			x.VLAN = w.VLAN
			used = append(used, w.VLAN)
		}
		f.Wifi = append(f.Wifi, x)
	}
	clients, err := m.clients(ctx)
	if err != nil {
		return f, err
	}
	for _, c := range clients {
		if a := mac(c.MAC); a != "" && c.Status == "Online" {
			x := Client{MAC: a, Name: c.Name, Address: c.IP, Equipment: mac(c.Device), Wifi: c.SSID}
			if c.SSID == "" {
				x.Port = c.Port
			}
			f.Clients = append(f.Clients, x)
		}
	}
	// Some networks have no such map. The rest still counts.
	f.Neighbours, _ = m.neighbours(ctx)
	f.Carried = lists
	f.addVLANs(used...)
	return f, nil
}

// trunk finds the port that leads to the firewall.
func (m *meraki) trunk(ctx context.Context, w Want) (serial string, port *merakiPort, err error) {
	clients, err := m.clients(ctx)
	if err != nil {
		return "", nil, err
	}
	i := slices.IndexFunc(clients, func(c merakiClient) bool { return c.Port != "" && slices.Contains(w.MACs, mac(c.MAC)) })
	if i < 0 {
		return "", nil, nil
	}
	devices, err := m.devices(ctx)
	if err != nil {
		return "", nil, err
	}
	for _, d := range devices {
		if mac(d.MAC) != mac(clients[i].Device) || d.Kind != "switch" {
			continue
		}
		ports, err := m.ports(ctx, d.Serial)
		if err != nil {
			return "", nil, err
		}
		if j := slices.IndexFunc(ports, func(p merakiPort) bool { return p.ID == clients[i].Port }); j >= 0 {
			return d.Serial, &ports[j], nil
		}
	}
	return "", nil, nil
}

func (m *meraki) Check(ctx context.Context, f Facts, w Want) ([]Finding, error) {
	serial, port, err := m.trunk(ctx, w)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, n := range w.Networks {
		if n.VLAN == 0 || port == nil || port.Type == "trunk" && vlanIn(port.Allowed, n.VLAN) {
			continue
		}
		now := "It carries only " + port.Allowed
		if port.Type != "trunk" {
			now = "It carries no VLANs with a number"
		}
		out = append(out, Finding{ID: fmt.Sprintf("vlan-%d", n.VLAN), Title: fmt.Sprintf("VLAN %d (%s) does not reach this firewall", n.VLAN, n.Name),
			Now: now, Wanted: fmt.Sprintf("Port %s of the switch, which leads to this firewall, also carries VLAN %d", port.ID, n.VLAN),
			Why: "Devices in this VLAN can only then reach the firewall",
			Fix: func(ctx context.Context) error { return m.AddNetwork(ctx, f, w, n) }})
	}
	if w.Timezone != "" && m.timezone != "" && m.timezone != w.Timezone {
		out = append(out, Finding{ID: "timezone", Title: "Time zone", Now: m.timezone, Wanted: w.Timezone, Why: "Logs and schedules on both then show the same time",
			Fix: func(ctx context.Context) error {
				err := m.do(ctx, http.MethodPut, m.at(""), map[string]any{"timeZone": w.Timezone}, nil)
				if err == nil {
					m.timezone = w.Timezone
				}
				return err
			}})
	}
	dhcp := slices.ContainsFunc(w.Networks, func(n Wanted) bool { return n.DHCP })
	if dhcp && serial != "" {
		var policy struct {
			Default string   `json:"defaultPolicy"`
			Allowed []string `json:"allowedServers"`
		}
		err := m.do(ctx, http.MethodGet, m.at("/switch/dhcpServerPolicy"), nil, &policy)
		if err != nil && !refused(err, 400, 404) {
			return nil, err
		}
		allowed := slices.Clone(policy.Allowed)
		for _, a := range w.MACs {
			if !slices.ContainsFunc(allowed, func(s string) bool { return mac(s) == a }) {
				allowed = append(allowed, a)
			}
		}
		if err == nil && (policy.Default != "block" || len(allowed) > len(policy.Allowed)) {
			now := "Any device can act as a DHCP server"
			if policy.Default == "block" {
				now = "This firewall is not among the allowed DHCP servers"
			}
			out = append(out, Finding{ID: "dhcp-guard", Title: "Protection against strange DHCP servers", Now: now, Wanted: "Only this firewall, and those already allowed",
				Why:  "Another DHCP server, such as a router that someone plugs in, can lead devices around the firewall",
				Risk: "Another DHCP server that you use on purpose stops working", Careful: policy.Default != "block",
				Fix: func(ctx context.Context) error {
					return m.do(ctx, http.MethodPut, m.at("/switch/dhcpServerPolicy"), map[string]any{"defaultPolicy": "block", "allowedServers": allowed}, nil)
				}})
		}
	}
	wifi, err := m.wifi(ctx)
	if err != nil {
		return nil, err
	}
	for _, x := range wifi {
		if !x.Enabled || x.Mode != "NAT mode" {
			continue
		}
		out = append(out, Finding{ID: fmt.Sprintf("nat-%d", x.Number), Title: "Own addresses in the Wi-Fi network " + x.Name, Now: "The access points give out addresses and hide the devices behind their own", Wanted: "Devices get their address from this firewall",
			Why: "The firewall then sees each device, and policies can tell them apart", Risk: "Devices reconnect, and can then reach others in that network", Careful: true,
			Fix: func(ctx context.Context) error {
				return m.do(ctx, http.MethodPut, m.at("/wireless/ssids/"+strconv.Itoa(x.Number)), map[string]any{"ipAssignmentMode": "Bridge mode", "useVlanTagging": false}, nil)
			}})
	}
	return out, nil
}

// AddNetwork lets the port to the firewall and those to switches above carry a VLAN.
func (m *meraki) AddNetwork(ctx context.Context, _ Facts, w Want, n Wanted) error {
	serial, port, err := m.trunk(ctx, w)
	if err != nil {
		return err
	}
	if port == nil {
		return errors.New("Meraki does not see this firewall at any switch port, so it is not clear which port has to carry the VLAN")
	}
	devices, err := m.devices(ctx)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if d.Kind != "switch" {
			continue
		}
		ports, err := m.ports(ctx, d.Serial)
		if err != nil {
			return err
		}
		for _, p := range ports {
			own := d.Serial == serial && p.ID == port.ID
			if !own && (!p.uplink || p.Type != "trunk") || p.Type == "trunk" && vlanIn(p.Allowed, n.VLAN) {
				continue
			}
			// The network of the port without a number stays as it is.
			set := map[string]any{"allowedVlans": strings.Trim(p.Allowed+","+strconv.Itoa(n.VLAN), ",")}
			if p.Type != "trunk" {
				set = map[string]any{"type": "trunk", "vlan": max(p.VLAN, 1), "allowedVlans": "all"}
			}
			if err := m.do(ctx, http.MethodPut, "/devices/"+url.PathEscape(d.Serial)+"/switch/ports/"+url.PathEscape(p.ID), set, nil); err != nil {
				return fmt.Errorf("port %s of %s: %w", p.ID, or(d.Name, d.Serial), err)
			}
		}
	}
	return nil
}

func (m *meraki) SetPort(ctx context.Context, _ Facts, equipment, port string, vlan int) error {
	devices, err := m.devices(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(devices, func(d merakiDevice) bool { return mac(d.MAC) == mac(equipment) })
	if i < 0 {
		return fmt.Errorf("there is no switch %s", equipment)
	}
	return m.do(ctx, http.MethodPut, "/devices/"+url.PathEscape(devices[i].Serial)+"/switch/ports/"+url.PathEscape(port), map[string]any{"vlan": max(vlan, 1)}, nil)
}

func (m *meraki) SetWifi(ctx context.Context, _ Facts, id string, vlan int) error {
	all, err := m.wifi(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(w merakiWifi) bool { return strconv.Itoa(w.Number) == id })
	if i < 0 {
		return fmt.Errorf("there is no Wi-Fi network %q", id)
	}
	if mode := all[i].Mode; mode != "Bridge mode" && mode != "Layer 3 roaming" {
		return fmt.Errorf("this Wi-Fi network works in %q, which has no VLAN. Check the settings first", mode)
	}
	set := map[string]any{"useVlanTagging": vlan > 0}
	if vlan > 0 {
		set["defaultVlanId"] = vlan
	}
	return m.do(ctx, http.MethodPut, m.at("/wireless/ssids/"+id), set, nil)
}

func (m *meraki) Block(ctx context.Context, a string, on bool) error {
	policy := "Normal"
	if on {
		policy = "Blocked"
	}
	// This works for devices that it has not seen yet, too.
	return m.do(ctx, http.MethodPost, m.at("/clients/provision"), map[string]any{"clients": []any{map[string]any{"mac": a}}, "devicePolicy": policy}, nil)
}

// appliance lists the ports of the gateway, of which a network has one.
func (m *meraki) appliance(ctx context.Context, own string) ([]Interface, error) {
	var in []struct {
		Number  int  `json:"number"`
		Enabled bool `json:"enabled"`
	}
	// A gateway that only passes traffic on has no such ports.
	if err := m.do(ctx, http.MethodGet, m.at("/appliance/ports"), nil, &in); err != nil && !refused(err, 400, 403, 404) {
		return nil, err
	}
	var out []Interface
	for _, p := range in {
		n := strconv.Itoa(p.Number)
		if !slices.ContainsFunc(out, func(i Interface) bool { return i.ID == own+"/"+n }) {
			out = append(out, Interface{ID: own + "/" + n, Name: "Port " + n, Kind: api.ControllerInterfaceKindPort, Equipment: own, Enabled: p.Enabled})
		}
	}
	return out, nil
}

func (m *meraki) Switch(ctx context.Context, f Facts, i Interface, on bool) error {
	change := map[string]any{"enabled": on}
	if i.Wifi != "" {
		return m.do(ctx, http.MethodPut, m.at("/wireless/ssids/"+url.PathEscape(i.Wifi)), change, nil)
	}
	e, _, err := f.at(i.Equipment, i.Port)
	if i.Port == "" {
		_, n, _ := strings.Cut(i.ID, "/")
		return m.do(ctx, http.MethodPut, m.at("/appliance/ports/"+url.PathEscape(n)), change, nil)
	} else if err != nil {
		return err
	}
	return m.do(ctx, http.MethodPut, "/devices/"+url.PathEscape(e.id)+"/switch/ports/"+url.PathEscape(i.Port), change, nil)
}

func (m *meraki) Restart(ctx context.Context, e Equipment) error {
	return m.do(ctx, http.MethodPost, "/devices/"+url.PathEscape(e.id)+"/reboot", nil, nil)
}
