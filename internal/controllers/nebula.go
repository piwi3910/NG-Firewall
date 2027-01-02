package controllers

import (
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

// nebula uses the open API of Zyxel Nebula. It offers the ports of switches and
// blocking, and turns Wi-Fi networks on and off, but cannot choose their VLAN.
type nebula struct {
	*caller
	org, site string
}

func openNebula(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	call.header.Set("X-ZyxelNebula-API-Key", model.Str(c.Key))
	call.base += "/v1/nebula"
	var orgs []struct {
		ID string `json:"orgId"`
	}
	if err := call.do(ctx, http.MethodGet, "/organizations", nil, &orgs); refused(err, 401, 403) {
		return nil, errors.New("Nebula refused the API key")
	} else if err != nil {
		return nil, err
	}
	type site struct {
		ID   string `json:"siteId"`
		Name string `json:"name"`
		org  string
	}
	var all []site
	for _, o := range orgs {
		var some []site
		if err := call.do(ctx, http.MethodGet, "/organizations/"+url.PathEscape(o.ID)+"/sites", nil, &some); err != nil && !refused(err, 403, 404) {
			return nil, err
		}
		for i := range some {
			some[i].org = o.ID
		}
		all = append(all, some...)
	}
	s, err := pick(all, model.Str(c.Site), func(s site) string { return s.Name })
	if err != nil {
		return nil, err
	}
	return &nebula{caller: call, org: s.org, site: s.ID}, nil
}

func (n *nebula) Close() { n.close() }

func (n *nebula) at(path string) string { return "/" + url.PathEscape(n.site) + path }

type nebulaDevice struct {
	ID    string `json:"devId"`
	Name  string `json:"name"`
	MAC   string `json:"mac"`
	Model string `json:"model"`
	Type  string `json:"type"`
}

func (d nebulaDevice) kind() api.ControllerEquipmentKind {
	t := strings.ToUpper(d.Type)
	switch {
	case strings.HasPrefix(t, "SW"):
		return api.ControllerEquipmentKindSwitch
	case strings.HasPrefix(t, "AP"), strings.HasPrefix(t, "ACCESS"):
		return api.ControllerEquipmentKindAccessPoint
	case strings.HasPrefix(t, "GW"), strings.HasPrefix(t, "GATEWAY"), strings.HasPrefix(t, "FIREWALL"):
		return api.ControllerEquipmentKindGateway
	}
	return api.ControllerEquipmentKindOther
}

func (n *nebula) devices(ctx context.Context) ([]nebulaDevice, error) {
	var sites []struct {
		ID      string         `json:"siteId"`
		Devices []nebulaDevice `json:"devices"`
	}
	if err := n.do(ctx, http.MethodGet, "/organizations/"+url.PathEscape(n.org)+"/sites/devices", nil, &sites); err != nil {
		return nil, err
	}
	for _, s := range sites {
		if s.ID == n.site {
			return s.Devices, nil
		}
	}
	return nil, nil
}

type nebulaPort struct {
	Number  int      `json:"portNum"`
	Enabled bool     `json:"enabled"`
	Trunk   bool     `json:"trunk"`
	VLAN    int      `json:"portVid"`
	Allowed []string `json:"allowedVLAN"`
	HasPoE  bool     `json:"hasPse"`
	PoE     *bool    `json:"pseEnabled"`
}

func (p nebulaPort) allowed() string { return strings.Join(p.Allowed, ",") }

func (n *nebula) port(id, path string) string { return n.at("/sw/" + url.PathEscape(id) + path) }

func (n *nebula) ports(ctx context.Context, id string) ([]nebulaPort, error) {
	var out []nebulaPort
	return out, n.do(ctx, http.MethodGet, n.port(id, "/port-settings"), nil, &out)
}

func (n *nebula) set(ctx context.Context, id string, p nebulaPort) error {
	in := map[string]any{"portNum": p.Number, "enabled": p.Enabled, "trunk": p.Trunk, "portVid": max(p.VLAN, 1), "allowedVLAN": append([]string{}, p.Allowed...), "pseEnabled": nil}
	if p.HasPoE {
		in["pseEnabled"] = p.PoE
	}
	return n.do(ctx, http.MethodPost, n.port(id, "/port-settings"), in, nil)
}

type nebulaHost struct {
	MAC  string `json:"macAddress"`
	VLAN int    `json:"vlan"`
	Port int    `json:"portNum"`
}

func (n *nebula) hosts(ctx context.Context, id string) ([]nebulaHost, error) {
	var out []nebulaHost
	return out, n.do(ctx, http.MethodGet, n.port(id, "/l2-mac-table"), nil, &out)
}

func (n *nebula) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "Zyxel Nebula"}
	devices, err := n.devices(ctx)
	if err != nil {
		return f, err
	}
	own := map[string]bool{}
	for _, d := range devices {
		own[mac(d.MAC)] = true
	}
	var used []int
	var lists []string
	for _, d := range devices {
		e := Equipment{id: d.ID, CanRestart: true, MAC: mac(d.MAC), Name: or(d.Name, d.MAC), Model: d.Model, Kind: d.kind(), Up: true}
		if e.Kind != api.ControllerEquipmentKindSwitch {
			f.Equipment = append(f.Equipment, e)
			continue
		}
		ports, err := n.ports(ctx, d.ID)
		if err != nil {
			return f, err
		}
		var states []struct {
			Number int    `json:"portNum"`
			Speed  string `json:"linkSpeed"`
		}
		// A switch that is off has no state and no table of devices.
		if err := n.do(ctx, http.MethodGet, n.port(d.ID, "/ports-status"), nil, &states); err != nil && !refused(err, 400, 404, 500, 503, 504) {
			return f, err
		} else if err != nil {
			e.Up = false
		}
		var hosts []nebulaHost
		if e.Up {
			if hosts, err = n.hosts(ctx, d.ID); err != nil && !refused(err, 400, 404, 500, 503, 504) {
				return f, err
			}
		}
		leads := map[int]bool{}
		for _, h := range hosts {
			a := mac(h.MAC)
			if own[a] {
				leads[h.Port] = true
			} else if a != "" {
				f.Clients = append(f.Clients, Client{MAC: a, Equipment: e.MAC, Port: strconv.Itoa(h.Port)})
			}
		}
		for _, p := range ports {
			x := Port{ID: strconv.Itoa(p.Number), Uplink: p.Trunk || leads[p.Number], Leads: leads[p.Number], CanSwitch: true, Enabled: p.Enabled}
			if p.VLAN > 1 {
				x.VLAN = p.VLAN
			}
			for _, s := range states {
				if s.Number == p.Number {
					x.Up = strings.ContainsAny(s.Speed, "123456789")
				}
			}
			if p.Trunk {
				lists = append(lists, p.allowed())
			}
			used = append(used, p.VLAN)
			e.Ports = append(e.Ports, x)
		}
		f.Equipment = append(f.Equipment, e)
	}
	wifi, err := n.wifi(ctx)
	if err != nil {
		return f, err
	}
	for _, w := range wifi {
		if name := text(w, "name"); name != "" {
			on, _ := w["enabled"].(bool)
			f.Wifi = append(f.Wifi, Wifi{ID: strconv.Itoa(num(w["id"])), Name: name, Fixed: true, Enabled: on})
		}
	}
	f.Carried = lists
	f.addVLANs(used...)
	return f, nil
}

// trunk finds the port that leads to the firewall. On a chain of switches that
// is the one with the fewest devices behind it.
func (n *nebula) trunk(ctx context.Context, w Want) (id string, port *nebulaPort, err error) {
	devices, err := n.devices(ctx)
	if err != nil {
		return "", nil, err
	}
	fewest := 0
	for _, d := range devices {
		if d.kind() != api.ControllerEquipmentKindSwitch {
			continue
		}
		hosts, err := n.hosts(ctx, d.ID)
		if refused(err, 400, 404, 500, 503, 504) {
			continue
		} else if err != nil {
			return "", nil, err
		}
		i := slices.IndexFunc(hosts, func(h nebulaHost) bool { return slices.Contains(w.MACs, mac(h.MAC)) })
		if i < 0 {
			continue
		}
		at, count := hosts[i].Port, 0
		for _, h := range hosts {
			if h.Port == at && !slices.Contains(w.MACs, mac(h.MAC)) {
				count++
			}
		}
		if port != nil && count >= fewest {
			continue
		}
		ports, err := n.ports(ctx, d.ID)
		if err != nil {
			return "", nil, err
		}
		if j := slices.IndexFunc(ports, func(p nebulaPort) bool { return p.Number == at }); j >= 0 {
			id, port, fewest = d.ID, &ports[j], count
		}
	}
	return id, port, nil
}

func (n *nebula) Check(ctx context.Context, f Facts, w Want) ([]Finding, error) {
	_, port, err := n.trunk(ctx, w)
	if err != nil {
		return nil, err
	}
	if port == nil {
		return byHand(w), nil
	}
	var out []Finding
	for _, x := range w.Networks {
		if x.VLAN == 0 || port.Trunk && vlanIn(port.allowed(), x.VLAN) {
			continue
		}
		now := "It carries only " + or(port.allowed(), "the network without a number")
		if !port.Trunk {
			now = "It carries no VLANs with a number"
		}
		out = append(out, Finding{ID: fmt.Sprintf("vlan-%d", x.VLAN), Title: fmt.Sprintf("VLAN %d (%s) does not reach this firewall", x.VLAN, x.Name),
			Now: now, Wanted: fmt.Sprintf("Port %d of the switch, which leads to this firewall, also carries VLAN %d", port.Number, x.VLAN),
			Why: "Devices in this VLAN can only then reach the firewall",
			Fix: func(ctx context.Context) error { return n.AddNetwork(ctx, f, w, x) }})
	}
	return out, nil
}

// AddNetwork lets the port to the firewall and those to other equipment carry a VLAN.
func (n *nebula) AddNetwork(ctx context.Context, _ Facts, w Want, x Wanted) error {
	id, port, err := n.trunk(ctx, w)
	if err != nil {
		return err
	}
	if port == nil {
		return errors.New("Nebula does not see this firewall at any switch port, so it is not clear which port has to carry the VLAN")
	}
	devices, err := n.devices(ctx)
	if err != nil {
		return err
	}
	own := func(h nebulaHost) bool {
		return slices.ContainsFunc(devices, func(d nebulaDevice) bool { return mac(d.MAC) == mac(h.MAC) })
	}
	for _, d := range devices {
		if d.kind() != api.ControllerEquipmentKindSwitch {
			continue
		}
		ports, err := n.ports(ctx, d.ID)
		if err != nil {
			return err
		}
		hosts, err := n.hosts(ctx, d.ID)
		if err != nil && !refused(err, 400, 404, 500, 503, 504) {
			return err
		}
		for _, p := range ports {
			firewall := d.ID == id && p.Number == port.Number
			leads := p.Trunk && slices.ContainsFunc(hosts, func(h nebulaHost) bool { return h.Port == p.Number && own(h) })
			if !firewall && !leads || p.Trunk && vlanIn(p.allowed(), x.VLAN) {
				continue
			}
			if p.Trunk {
				p.Allowed = append(p.Allowed, strconv.Itoa(x.VLAN))
			} else {
				p.Trunk, p.Allowed = true, []string{"all"}
			}
			if err := n.set(ctx, d.ID, p); err != nil {
				return fmt.Errorf("port %d of %s: %w", p.Number, or(d.Name, d.MAC), err)
			}
		}
	}
	return nil
}

func (n *nebula) SetPort(ctx context.Context, _ Facts, equipment, port string, vlan int) error {
	devices, err := n.devices(ctx)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if mac(d.MAC) != mac(equipment) {
			continue
		}
		ports, err := n.ports(ctx, d.ID)
		if err != nil {
			return err
		}
		for _, p := range ports {
			if strconv.Itoa(p.Number) == port {
				p.VLAN = max(vlan, 1)
				return n.set(ctx, d.ID, p)
			}
		}
	}
	return fmt.Errorf("there is no port %s on %s", port, equipment)
}

func (n *nebula) SetWifi(context.Context, Facts, string, int) error { return ErrUnsupported }

func (n *nebula) Block(ctx context.Context, a string, on bool) error {
	if !on {
		for _, side := range []string{"ap", "sw"} {
			// 400 means that it was not blocked there.
			if err := n.do(ctx, http.MethodDelete, n.at("/"+side+"-client-policy/"+url.PathEscape(a)), nil, nil); err != nil && !refused(err, 400, 404) {
				return err
			}
		}
		return nil
	}
	if err := n.do(ctx, http.MethodPut, n.at("/ap-client-policy"), []any{map[string]any{"macAddress": a, "policyAction": "BLOCKED"}}, nil); err != nil {
		return err
	}
	// A switch blocks it in the VLAN where it is.
	devices, err := n.devices(ctx)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if d.kind() != api.ControllerEquipmentKindSwitch {
			continue
		}
		hosts, err := n.hosts(ctx, d.ID)
		if err != nil {
			continue
		}
		for _, h := range hosts {
			if mac(h.MAC) == a {
				return n.do(ctx, http.MethodPut, n.at("/sw-client-policy"), []any{map[string]any{"macAddress": a, "policyAction": "BLOCKED", "vid": h.VLAN}}, nil)
			}
		}
	}
	return nil
}

// wifi reads the eight places for a Wi-Fi network that a site has.
func (n *nebula) wifi(ctx context.Context) ([]map[string]any, error) {
	var out []map[string]any
	err := n.do(ctx, http.MethodGet, n.at("/ap/wlan-settings"), nil, &out)
	if refused(err, 400, 403, 404, 500, 503, 504) {
		return nil, nil // a site without access points
	}
	for i := range out {
		if out[i]["id"] == nil {
			out[i]["id"] = float64(i + 1)
		}
	}
	return out, err
}

func (n *nebula) Switch(ctx context.Context, f Facts, i Interface, on bool) error {
	if i.Wifi != "" {
		all, err := n.wifi(ctx)
		if err != nil {
			return err
		}
		for _, w := range all {
			if strconv.Itoa(num(w["id"])) != i.Wifi {
				continue
			}
			// Nebula wants the password with every change, so it has to be right.
			key, there := w["wpaKey"].(string)
			if !there || key != "" && strings.Trim(key, "*•") == "" {
				return errors.New("Nebula does not tell the password of this Wi-Fi network, and a change without it would lose it. Turn it on or off in Nebula")
			}
			w["enabled"] = on
			return n.do(ctx, http.MethodPatch, n.at("/ap/wlan-settings"), []any{w}, nil)
		}
		return fmt.Errorf("there is no Wi-Fi network %q", i.Wifi)
	}
	e, _, err := f.at(i.Equipment, i.Port)
	if err != nil {
		return err
	}
	ports, err := n.ports(ctx, e.id)
	if err != nil {
		return err
	}
	for _, p := range ports {
		if strconv.Itoa(p.Number) == i.Port {
			p.Enabled = on
			return n.set(ctx, e.id, p)
		}
	}
	return fmt.Errorf("there is no port %s on %s", i.Port, e.Name)
}

func (n *nebula) Restart(ctx context.Context, e Equipment) error {
	return n.do(ctx, http.MethodPost, n.at("/livetool/"+url.PathEscape(e.id)+"/reboot"), nil, nil)
}
