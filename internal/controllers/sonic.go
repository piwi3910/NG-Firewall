package controllers

import (
	"context"
	"encoding/json"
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

// sonic uses the RESTCONF API of a switch with SONiC, which its management
// framework offers. The paths and values are those that Dell's modules for
// Ansible use.
type sonic struct{ *caller }

const (
	sonicInterfaces = "/restconf/data/openconfig-interfaces:interfaces"
	sonicVlans      = "/restconf/data/sonic-vlan:sonic-vlan"
	sonicDevice     = "/restconf/data/sonic-device-metadata:sonic-device-metadata/DEVICE_METADATA/DEVICE_METADATA_LIST=localhost"
	sonicHosts      = "/restconf/data/openconfig-network-instance:network-instances/network-instance=default/fdb/mac-table/entries"
	sonicLldp       = "/restconf/data/openconfig-lldp:lldp/config"
	sonicNear       = "/restconf/data/openconfig-lldp:lldp/interfaces"
	sonicNtp        = "/restconf/data/openconfig-system:system/ntp"
	sonicGuard      = "/restconf/data/openconfig-dhcp-snooping:dhcp-snooping/config"
)

func openSonic(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	r, _ := http.NewRequest(http.MethodGet, call.base, nil)
	r.SetBasicAuth(model.Str(c.Username), model.Str(c.Password))
	call.header.Set("Authorization", r.Header.Get("Authorization"))
	call.header.Set("Accept", "application/yang-data+json")
	s := &sonic{call}
	about, err := s.about(ctx)
	switch {
	case refused(err, 401, 403):
		return nil, errors.New("the switch refused the user name or password. The user needs the role admin")
	case refused(err, 404):
		return nil, errors.New("this switch has no RESTCONF API. Its edition of SONiC needs the management framework")
	case err != nil:
		return nil, err
	case about == nil:
		return nil, errors.New("the answer is not from such a controller. Check the address and the type")
	}
	return s, nil
}

func (s *sonic) Close() { s.close() }

// get reads a part that a switch may not have.
func (s *sonic) get(ctx context.Context, path string, out any) (bool, error) {
	err := s.do(ctx, http.MethodGet, path, nil, out)
	if refused(err, 404) {
		return false, nil
	}
	return err == nil, err
}

func (s *sonic) patch(ctx context.Context, path string, in any) error {
	return s.do(ctx, http.MethodPatch, path, in, nil)
}

type sonicAbout struct {
	Hostname string `json:"hostname"`
	Model    string `json:"hwsku"`
	MAC      string `json:"mac"`
}

func (s *sonic) about(ctx context.Context) (*sonicAbout, error) {
	var out struct {
		List []sonicAbout `json:"sonic-device-metadata:DEVICE_METADATA_LIST"`
	}
	if err := s.do(ctx, http.MethodGet, sonicDevice, nil, &out); err != nil || len(out.List) == 0 {
		return nil, err
	}
	return &out.List[0], nil
}

// vlanSet reads VLANs, which are numbers, or text for a range.
type vlanSet []any

func (v vlanSet) any() bool { return len(v) > 0 }

type sonicSwitched struct {
	VLAN struct {
		Config struct {
			Access int     `json:"access-vlan"`
			Trunk  vlanSet `json:"trunk-vlans"`
		} `json:"config"`
	} `json:"openconfig-vlan:switched-vlan"`
}

type sonicPort struct {
	Name   string `json:"name"`
	Config struct {
		Description string `json:"description"`
		Enabled     *bool  `json:"enabled"`
	} `json:"config"`
	State struct {
		Oper string `json:"oper-status"`
	} `json:"state"`
	Ethernet  *sonicSwitched `json:"openconfig-if-ethernet:ethernet"`
	Aggregate *sonicSwitched `json:"openconfig-if-aggregate:aggregation"`
}

// switched tells the VLANs of a port, and where they are set.
func (p sonicPort) switched() (sonicSwitched, string) {
	key, v := "openconfig-if-ethernet:ethernet", p.Ethernet
	if strings.HasPrefix(p.Name, "PortChannel") {
		key, v = "openconfig-if-aggregate:aggregation", p.Aggregate
	}
	path := sonicInterfaces + "/interface=" + url.PathEscape(p.Name) + "/" + key + "/openconfig-vlan:switched-vlan/config"
	if v == nil {
		return sonicSwitched{}, path
	}
	return *v, path
}

func (s *sonic) ports(ctx context.Context) ([]sonicPort, error) {
	var in struct {
		All struct {
			List []sonicPort `json:"interface"`
		} `json:"openconfig-interfaces:interfaces"`
	}
	if err := s.do(ctx, http.MethodGet, sonicInterfaces, nil, &in); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(in.All.List, func(p sonicPort) bool {
		return !strings.HasPrefix(p.Name, "Eth") && !strings.HasPrefix(p.Name, "PortChannel")
	}), nil
}

// hosts tells at which port the switch saw each device.
func (s *sonic) hosts(ctx context.Context) ([]row, error) {
	type ref struct {
		Interface string `json:"interface"`
	}
	var in struct {
		All struct {
			List []struct {
				MAC       string `json:"mac-address"`
				Interface struct {
					Ref struct {
						Config ref `json:"config"`
						State  ref `json:"state"`
					} `json:"interface-ref"`
				} `json:"interface"`
			} `json:"entry"`
		} `json:"openconfig-network-instance:entries"`
	}
	if _, err := s.get(ctx, sonicHosts, &in); err != nil {
		return nil, err
	}
	var out []row
	for _, h := range in.All.List {
		if a := mac(h.MAC); a != "" {
			out = append(out, row{"mac-address": a, "port": or(h.Interface.Ref.State.Interface, h.Interface.Ref.Config.Interface)})
		}
	}
	return out, nil
}

// neighbours tells what the switch sees through LLDP.
func (s *sonic) neighbours(ctx context.Context, own string) ([]Neighbour, error) {
	var in struct {
		All struct {
			List []struct {
				Name       string `json:"name"`
				Neighbours struct {
					List []struct {
						State struct {
							Chassis string `json:"chassis-id"`
							Name    string `json:"system-name"`
							Port    string `json:"port-id"`
						} `json:"state"`
						Capabilities struct {
							List []struct {
								State struct {
									Name    string `json:"name"`
									Enabled bool   `json:"enabled"`
								} `json:"state"`
							} `json:"capability"`
						} `json:"capabilities"`
					} `json:"neighbor"`
				} `json:"neighbors"`
			} `json:"interface"`
		} `json:"openconfig-lldp:interfaces"`
	}
	if _, err := s.get(ctx, sonicNear, &in); err != nil {
		return nil, err
	}
	var out []Neighbour
	for _, i := range in.All.List {
		for _, n := range i.Neighbours.List {
			var can []string
			for _, c := range n.Capabilities.List {
				if c.State.Enabled {
					can = append(can, c.State.Name)
				}
			}
			out = append(out, Neighbour{Equipment: own, Port: i.Name, MAC: mac(n.State.Chassis), Name: n.State.Name, FarPort: n.State.Port, Kind: kindOf(strings.Join(can, " "))})
		}
	}
	return out, nil
}

func (s *sonic) uplink(ctx context.Context, macs []string) (string, error) {
	hosts, err := s.hosts(ctx)
	if err != nil {
		return "", err
	}
	for _, h := range hosts {
		if slices.Contains(macs, h["mac-address"]) {
			return h["port"], nil
		}
	}
	return "", nil
}

func (s *sonic) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "SONiC", Networks: []Network{{Name: "untagged"}}}
	about, err := s.about(ctx)
	if err != nil {
		return f, err
	}
	if about == nil {
		return f, errors.New("the switch does not say what it is")
	}
	e := Equipment{MAC: mac(about.MAC), Name: or(about.Hostname, "SONiC"), Model: about.Model, Kind: api.ControllerEquipmentKindSwitch, Up: true}
	ports, err := s.ports(ctx)
	if err != nil {
		return f, err
	}
	for _, p := range ports {
		v, _ := p.switched()
		x := Port{ID: p.Name, Name: p.Config.Description, Up: p.State.Oper == "UP", Uplink: v.VLAN.Config.Trunk.any(), CanSwitch: true, Enabled: p.Config.Enabled == nil || *p.Config.Enabled}
		if v.VLAN.Config.Access > 1 {
			x.VLAN = v.VLAN.Config.Access
		}
		e.Ports = append(e.Ports, x)
	}
	var vlans struct {
		All struct {
			Table struct {
				List []struct {
					ID          json.Number `json:"vlanid"`
					Description string      `json:"description"`
				} `json:"VLAN_LIST"`
			} `json:"VLAN"`
		} `json:"sonic-vlan:sonic-vlan"`
	}
	if _, err := s.get(ctx, sonicVlans, &vlans); err != nil {
		return f, err
	}
	for _, v := range vlans.All.Table.List {
		if n, _ := strconv.Atoi(v.ID.String()); n > 1 {
			f.Networks = append(f.Networks, Network{ID: "Vlan" + v.ID.String(), Name: or(v.Description, "Vlan"+v.ID.String()), VLAN: n})
		}
	}
	hosts, err := s.hosts(ctx)
	if err != nil {
		return f, err
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		if a := h["mac-address"]; !seen[a] && a != e.MAC {
			seen[a] = true
			f.Clients = append(f.Clients, Client{MAC: a, Equipment: e.MAC, Port: h["port"]})
		}
	}
	f.Equipment = []Equipment{e}
	f.Neighbours, err = s.neighbours(ctx, e.MAC)
	return f, err
}

func (s *sonic) Check(ctx context.Context, f Facts, w Want) ([]Finding, error) {
	out := missing(s, f, w)
	uplink, err := s.uplink(ctx, w.MACs)
	if err != nil {
		return nil, err
	}

	var lldp struct {
		Config struct {
			Enabled *bool `json:"enabled"`
		} `json:"openconfig-lldp:config"`
	}
	// It is on unless somebody turned it off.
	if there, err := s.get(ctx, sonicLldp, &lldp); err != nil {
		return nil, err
	} else if there && lldp.Config.Enabled != nil && !*lldp.Config.Enabled {
		out = append(out, Finding{ID: "lldp", Title: "LLDP", Now: "Off", Wanted: "On", Why: "The firewall then sees at which port the switch is, and the map shows it",
			Fix: func(ctx context.Context) error {
				return s.patch(ctx, sonicLldp+"/enabled", map[string]any{"openconfig-lldp:enabled": true})
			}})
	}

	if w.Time != "" {
		var ntp struct {
			All struct {
				Servers struct {
					List []struct {
						Address string `json:"address"`
					} `json:"server"`
				} `json:"servers"`
			} `json:"openconfig-system:ntp"`
		}
		if _, err := s.get(ctx, sonicNtp, &ntp); err != nil {
			return nil, err
		}
		var now []string
		for _, x := range ntp.All.Servers.List {
			now = append(now, x.Address)
		}
		if !slices.Contains(now, w.Time) {
			out = append(out, Finding{ID: "time", Title: "Time server", Now: or(strings.Join(now, ", "), "None"), Wanted: strings.Join(append(slices.Clone(now), w.Time), ", "),
				Why: "Both then have the same time, also without the internet",
				Fix: func(ctx context.Context) error {
					return s.patch(ctx, sonicNtp+"/servers", map[string]any{"openconfig-system:servers": map[string]any{
						"server": []any{map[string]any{"address": w.Time, "config": map[string]any{"address": w.Time}}}}})
				}})
		}
	}

	var guard struct {
		Config struct {
			On bool `json:"dhcpv4-admin-enable"`
		} `json:"openconfig-dhcp-snooping:config"`
	}
	there, err := s.get(ctx, sonicGuard, &guard)
	if err != nil {
		return nil, err
	}
	var vlans []int
	for _, n := range w.Networks {
		if n.DHCP && n.VLAN > 0 && f.network(n.VLAN) != nil {
			vlans = append(vlans, n.VLAN)
		}
	}
	if there && !guard.Config.On && uplink != "" && len(vlans) > 0 {
		out = append(out, Finding{ID: "dhcp-guard", Title: "Protection against strange DHCP servers", Now: "Any device can act as a DHCP server", Wanted: "Only what is behind " + uplink + ", the port to this firewall",
			Why:  "Another DHCP server, such as a router that someone plugs in, can lead devices around the firewall",
			Risk: "Another DHCP server that you use on purpose stops working", Careful: true,
			Fix: func(ctx context.Context) error {
				// The other way round, nobody gets an address in between.
				if err := s.patch(ctx, sonicInterfaces+"/interface="+url.PathEscape(uplink)+"/dhcpv4-snooping-trust/config/dhcpv4-snooping-trust", map[string]any{"openconfig-interfaces:dhcpv4-snooping-trust": "ENABLE"}); err != nil {
					return err
				}
				for _, n := range vlans {
					if err := s.patch(ctx, fmt.Sprintf("%s/VLAN/VLAN_LIST=Vlan%d/dhcpv4_snooping_enable", sonicVlans, n), map[string]any{"sonic-vlan:dhcpv4_snooping_enable": "enable"}); err != nil {
						return err
					}
				}
				return s.patch(ctx, sonicGuard+"/dhcpv4-admin-enable", map[string]any{"openconfig-dhcp-snooping:dhcpv4-admin-enable": true})
			}})
	}
	return out, nil
}

func (s *sonic) AddNetwork(ctx context.Context, _ Facts, w Want, n Wanted) error {
	uplink, err := s.uplink(ctx, w.MACs)
	if err != nil {
		return err
	}
	if uplink == "" {
		return errors.New("the switch does not see this firewall at any port, so it is not clear which port has to carry the VLAN")
	}
	ports, err := s.ports(ctx)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("Vlan%d", n.VLAN)
	if err := s.patch(ctx, sonicInterfaces, map[string]any{"openconfig-interfaces:interfaces": map[string]any{
		"interface": []any{map[string]any{"name": name, "config": map[string]any{"name": name}}}}}); err != nil {
		return err
	}
	// Not every edition keeps a description, and it works without.
	if err := s.patch(ctx, sonicVlans+"/VLAN/VLAN_LIST="+name+"/description", map[string]any{"sonic-vlan:description": n.Name}); err != nil && !refused(err, 400, 404, 405, 500, 501) {
		return err
	}
	for _, p := range ports {
		v, path := p.switched()
		if p.Name != uplink && !v.VLAN.Config.Trunk.any() {
			continue
		}
		if err := s.patch(ctx, path, map[string]any{"openconfig-vlan:config": map[string]any{"trunk-vlans": []int{n.VLAN}}}); err != nil {
			return fmt.Errorf("port %s: %w", p.Name, err)
		}
	}
	return nil
}

func (s *sonic) SetPort(ctx context.Context, f Facts, _, port string, vlan int) error {
	if f.network(vlan) == nil {
		return fmt.Errorf("the switch does not know %s", vlanName(vlan))
	}
	_, path := sonicPort{Name: port}.switched()
	return s.patch(ctx, path, map[string]any{"openconfig-vlan:config": map[string]any{"access-vlan": max(vlan, 1)}})
}

func (s *sonic) SetWifi(context.Context, Facts, string, int) error { return ErrUnsupported }

func (s *sonic) Block(context.Context, string, bool) error { return ErrUnsupported }

func (s *sonic) Switch(ctx context.Context, _ Facts, i Interface, on bool) error {
	return s.patch(ctx, sonicInterfaces+"/interface="+url.PathEscape(i.Port)+"/config", map[string]any{"openconfig-interfaces:config": map[string]any{"enabled": on}})
}

// Restart is not in the documented API of SONiC.
func (s *sonic) Restart(context.Context, Equipment) error { return ErrUnsupported }
