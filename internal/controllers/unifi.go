package controllers

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// unifi uses the interface of the web pages of UniFi Network, with a local
// account, or with an API key where UniFi OS takes one there. The official API,
// in unifikey.go, lacks most of what we need.
type unifi struct {
	*caller
	root string // before the paths, on a console with other programs
	site string
	key  *unifiKey // the official API, if we have a key instead of an account
}

func openUnifi(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	if model.Str(c.Username) == "" {
		return openUnifiKey(ctx, call, c)
	}
	u := &unifi{caller: call, site: cmp.Or(model.Str(c.Site), "default")}
	call.after = func(r *http.Response) {
		for _, h := range []string{"X-Updated-Csrf-Token", "X-Csrf-Token"} {
			if t := r.Header.Get(h); t != "" {
				call.header.Set("X-Csrf-Token", t)
				return
			}
		}
		for _, k := range r.Cookies() {
			if k.Name == "csrf_token" {
				call.header.Set("X-Csrf-Token", k.Value)
			}
		}
	}
	who := map[string]any{"username": model.Str(c.Username), "password": model.Str(c.Password)}
	// A console with UniFi OS signs in elsewhere than the program by itself.
	err := call.do(ctx, http.MethodPost, "/api/auth/login", who, nil)
	if err == nil {
		u.root = "/proxy/network"
	} else if refused(err, 404, 302, 400, 401, 405) {
		if again := call.do(ctx, http.MethodPost, "/api/login", who, nil); again == nil || !refused(again, 404, 302, 405) {
			err = again
		}
	}
	switch {
	case refused(err, 400, 401, 403):
		return nil, errors.New("the controller refused the user name or password. Use a local account without a second factor")
	case refused(err, 499):
		return nil, errors.New("this account needs a second factor. Make a local account for the firewall without one")
	case refused(err, 429):
		return nil, errors.New("the controller refuses to sign in for a while after too many attempts")
	case err != nil:
		return nil, err
	}
	name, err := u.siteName(ctx, model.Str(c.Site))
	if err != nil {
		u.Close()
		return nil, err
	}
	u.site = name
	return u, nil
}

func (u *unifi) Close() {
	if u.key != nil {
		u.close()
		return
	}
	if u.root == "" {
		_ = u.do(context.Background(), http.MethodPost, "/api/logout", map[string]any{}, nil)
	} else {
		_ = u.do(context.Background(), http.MethodPost, "/api/auth/logout", map[string]any{}, nil)
	}
	u.close()
}

// data is do for answers that wrap a list.
func (u *unifi) data(ctx context.Context, method, path string, in, out any) error {
	var a struct {
		Meta struct{ Rc, Msg string }
		Data json.RawMessage
	}
	err := u.do(ctx, method, u.root+path, in, &a)
	var r *refusal
	if errors.As(err, &r) && json.Unmarshal(r.body, &a) == nil && a.Meta.Msg != "" {
		s := "the controller refused: " + a.Meta.Msg
		if a.Meta.Msg == "api.err.NoPermission" && u.key == nil {
			s = "the account on the controller may not do this. Give it the role of an administrator of the site"
		} else if a.Meta.Msg == "api.err.NoPermission" {
			s = "the API key may not do this. A key has the rights of the person who made it, so make it as an administrator of the site"
		}
		return &unifiError{s, r}
	}
	if u.key != nil && refused(err, 401, 403) {
		return &unifiError{"UniFi does not take the API key for this. Make the key as an administrator of the site, or enter a local account too", r}
	}
	if err != nil || out == nil {
		return err
	}
	if json.Unmarshal(a.Data, out) != nil {
		return errForeign
	}
	return nil
}

// unifiError says in words what the controller refused.
type unifiError struct {
	text string
	*refusal
}

func (e *unifiError) Error() string { return e.text }
func (e *unifiError) Unwrap() error { return e.refusal }

func (u *unifi) of(path string) string { return "/api/s/" + url.PathEscape(u.site) + path }

// siteName finds a site by the name that people see or the one in addresses.
func (u *unifi) siteName(ctx context.Context, want string) (string, error) {
	var sites []struct{ Name, Desc string }
	if err := u.data(ctx, http.MethodGet, "/api/self/sites", nil, &sites); err != nil {
		return "", err
	}
	for _, s := range sites {
		if s.Name == want || s.Desc == want || want == "" && s.Name == "default" {
			return s.Name, nil
		}
	}
	if want == "" && len(sites) > 0 {
		return sites[0].Name, nil
	}
	return "", fmt.Errorf("the controller has no site %q that this account may see", want)
}

type unifiNetwork struct {
	ID          string `json:"_id"`
	Name        string `json:"name"`
	Purpose     string `json:"purpose"`
	VLANEnabled bool   `json:"vlan_enabled"`
	VLAN        any    `json:"vlan"` // a number, or text in old versions
	DHCP        bool   `json:"dhcpd_enabled"`
	Guard       bool   `json:"dhcpguard_enabled"`
	Server1     string `json:"dhcpd_ip_1"`
	Server2     string `json:"dhcpd_ip_2"`
	Server3     string `json:"dhcpd_ip_3"`
}

func (n unifiNetwork) vlan() int {
	if !n.VLANEnabled {
		return 0
	}
	v, _ := strconv.Atoi(fmt.Sprint(n.VLAN))
	return v
}

// local tells whether devices can be in n, unlike an internet line or a VPN.
func (n unifiNetwork) local() bool {
	return slices.Contains([]string{"corporate", "guest", "vlan-only"}, n.Purpose)
}

type unifiDevice struct {
	ID        string            `json:"_id"`
	MAC       string            `json:"mac"`
	Name      string            `json:"name"`
	Model     string            `json:"model"`
	Type      string            `json:"type"`
	IP        string            `json:"ip"`
	Version   string            `json:"version"`
	State     int               `json:"state"`
	Overrides []json.RawMessage `json:"port_overrides"`
	Config    struct {
		Type string `json:"type"`
		DNS1 string `json:"dns1"`
	} `json:"config_network"`
	Uplink struct {
		MAC  string `json:"uplink_mac"`
		Port int    `json:"uplink_remote_port"`
		Own  int    `json:"port_idx"`
		Type string `json:"type"`
	} `json:"uplink"`
	Lldp []struct {
		Chassis string `json:"chassis_id"`
		Name    string `json:"chassis_descr"`
		Port    string `json:"port_id"`
		Own     int    `json:"local_port_idx"`
	} `json:"lldp_table"`
	Ports []struct {
		Index   int    `json:"port_idx"`
		Name    string `json:"name"`
		Up      bool   `json:"up"`
		Uplink  bool   `json:"is_uplink"`
		Network string `json:"native_networkconf_id"`
		Profile string `json:"portconf_id"`
	} `json:"port_table"`
}

func (u *unifi) networks(ctx context.Context) ([]unifiNetwork, error) {
	var out []unifiNetwork
	err := u.data(ctx, http.MethodGet, u.of("/rest/networkconf"), nil, &out)
	return slices.DeleteFunc(out, func(n unifiNetwork) bool { return !n.local() }), err
}

func (u *unifi) devices(ctx context.Context) ([]unifiDevice, error) {
	var out []unifiDevice
	return out, u.data(ctx, http.MethodGet, u.of("/stat/device"), nil, &out)
}

func (u *unifi) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "UniFi Network"}
	var about []struct{ Version string }
	if err := u.data(ctx, http.MethodGet, u.of("/stat/sysinfo"), nil, &about); err != nil {
		return f, err
	}
	if len(about) > 0 {
		f.Version = about[0].Version
	}
	nets, err := u.networks(ctx)
	if err != nil {
		return f, err
	}
	vlans := map[string]int{}
	for _, n := range nets {
		vlans[n.ID] = n.vlan()
		f.Networks = append(f.Networks, Network{ID: n.ID, Name: n.Name, VLAN: n.vlan()})
	}
	devices, err := u.devices(ctx)
	if err != nil {
		return f, err
	}
	for _, d := range devices {
		e := Equipment{CanRestart: true, MAC: mac(d.MAC), Name: or(d.Name, d.Model), Model: d.Model, Address: d.IP, Version: d.Version, Up: d.State == 1, Above: mac(d.Uplink.MAC), Kind: api.ControllerEquipmentKindOther}
		switch d.Type {
		case "usw":
			e.Kind = api.ControllerEquipmentKindSwitch
		case "uap":
			e.Kind = api.ControllerEquipmentKindAccessPoint
		case "ugw", "udm", "uxg":
			e.Kind = api.ControllerEquipmentKindGateway
		}
		if d.Uplink.Port > 0 {
			e.AbovePort = strconv.Itoa(d.Uplink.Port)
		}
		if e.Wireless = d.Uplink.Type == "wireless"; !e.Wireless && d.Uplink.Own > 0 {
			e.Port = strconv.Itoa(d.Uplink.Own)
		}
		for _, n := range d.Lldp {
			x := Neighbour{Equipment: e.MAC, MAC: mac(n.Chassis), Name: n.Name, FarPort: n.Port}
			if n.Own > 0 {
				x.Port = strconv.Itoa(n.Own)
			}
			f.Neighbours = append(f.Neighbours, x)
		}
		chosen, off := map[int]string{}, map[int]bool{}
		for _, raw := range d.Overrides {
			var o struct {
				Index   int    `json:"port_idx"`
				Network string `json:"native_networkconf_id"`
			}
			if json.Unmarshal(raw, &o) == nil {
				chosen[o.Index] = o.Network
			}
			var all map[string]any
			if json.Unmarshal(raw, &all) == nil {
				off[o.Index] = unifiOff(all)
			}
		}
		for _, p := range d.Ports {
			e.Ports = append(e.Ports, Port{ID: strconv.Itoa(p.Index), Name: p.Name, Up: p.Up, Uplink: p.Uplink, Leads: p.Uplink, CanSwitch: slices.Contains([]string{"usw", "udm", "uap"}, d.Type), Enabled: !off[p.Index], VLAN: vlans[cmp.Or(chosen[p.Index], p.Network)]})
		}
		f.Equipment = append(f.Equipment, e)
	}
	var clients []struct {
		MAC, Name, Hostname, IP, Essid string
		Wired                          bool   `json:"is_wired"`
		Switch                         string `json:"sw_mac"`
		Port                           int    `json:"sw_port"`
		AP                             string `json:"ap_mac"`
		Blocked                        bool
	}
	if err := u.data(ctx, http.MethodGet, u.of("/stat/sta"), nil, &clients); err != nil {
		return f, err
	}
	for _, c := range clients {
		x := Client{MAC: mac(c.MAC), Name: cmp.Or(c.Name, c.Hostname), Address: c.IP, Blocked: c.Blocked}
		if c.Wired {
			x.Equipment = mac(c.Switch)
			if c.Port > 0 {
				x.Port = strconv.Itoa(c.Port)
			}
		} else {
			x.Equipment, x.Wifi = mac(c.AP), c.Essid
		}
		f.Clients = append(f.Clients, x)
	}
	var wifi []struct {
		ID      string `json:"_id"`
		Name    string
		Enabled bool
		Network string `json:"networkconf_id"`
	}
	if err := u.data(ctx, http.MethodGet, u.of("/rest/wlanconf"), nil, &wifi); err != nil {
		return f, err
	}
	for _, w := range wifi {
		f.Wifi = append(f.Wifi, Wifi{ID: w.ID, Name: w.Name, Enabled: w.Enabled, VLAN: vlans[w.Network]})
	}
	return f, nil
}

// settings reads the settings of the site by their key.
func (u *unifi) settings(ctx context.Context) (map[string]map[string]any, error) {
	var all []map[string]any
	if err := u.data(ctx, http.MethodGet, u.of("/get/setting"), nil, &all); err != nil {
		return nil, err
	}
	out := map[string]map[string]any{}
	for _, s := range all {
		if k, ok := s["key"].(string); ok {
			out[k] = s
		}
	}
	return out, nil
}

// set changes some fields of a setting, and keeps the others.
func (u *unifi) set(key string, old, change map[string]any) func(context.Context) error {
	return func(ctx context.Context) error {
		s := maps.Clone(old)
		if s == nil {
			s = map[string]any{"key": key}
		}
		maps.Copy(s, change)
		return u.data(ctx, http.MethodPost, u.of("/set/setting/"+key), s, nil)
	}
}

func (u *unifi) put(kind, id string, change map[string]any) func(context.Context) error {
	return func(ctx context.Context) error {
		return u.data(ctx, http.MethodPut, u.of("/rest/"+kind+"/"+url.PathEscape(id)), change, nil)
	}
}

func text(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func (u *unifi) Check(ctx context.Context, f Facts, w Want) ([]Finding, error) {
	out := missing(u, f, w)
	settings, err := u.settings(ctx)
	if err != nil {
		return nil, err
	}
	if ntp := settings["ntp"]; w.Time != "" && (text(ntp, "ntp_server_1") != w.Time || text(ntp, "setting_preference") == "auto") {
		now := or(text(ntp, "ntp_server_1"), "The time servers of Ubiquiti")
		if text(ntp, "setting_preference") == "auto" {
			now = "The time servers of Ubiquiti"
		}
		out = append(out, Finding{ID: "time", Title: "Time server", Now: now, Wanted: w.Time,
			Why: "With one clock, the logs of the firewall and the equipment fit together. It also works without internet",
			Fix: u.set("ntp", ntp, map[string]any{"setting_preference": "manual", "ntp_server_1": w.Time})})
	}
	if l := settings["locale"]; w.Timezone != "" && text(l, "timezone") != w.Timezone {
		out = append(out, Finding{ID: "timezone", Title: "Time zone", Now: or(text(l, "timezone"), "Not set"), Wanted: w.Timezone,
			Why: "Schedules, such as for Wi-Fi, then follow the same time as those of the firewall",
			Fix: u.set("locale", l, map[string]any{"timezone": w.Timezone})})
	}
	gateway := slices.ContainsFunc(f.Equipment, func(e Equipment) bool { return e.Kind == api.ControllerEquipmentKindGateway })
	if gateway {
		out = append(out, Finding{ID: "gateway", Title: "A UniFi gateway is in this network too", Now: "It routes and filters", Wanted: "Only this firewall does. Take the gateway out, or use it only for its controller",
			Why: "Traffic that goes through the gateway passes this firewall unseen, or gets translated twice"})
	}
	nets, err := u.networks(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range nets {
		i := slices.IndexFunc(w.Networks, func(x Wanted) bool { return x.VLAN == n.vlan() && x.DHCP && x.Address.IsValid() })
		if i < 0 {
			continue
		}
		mine := w.Networks[i].Address.Addr().String()
		where := fmt.Sprintf("%s (%s)", n.Name, vlanName(n.vlan()))
		// Without a gateway the setting is there, but nothing gives out addresses.
		if gateway && n.DHCP {
			out = append(out, Finding{ID: fmt.Sprintf("dhcp-%d", n.vlan()), Title: "Second DHCP server in " + where, Now: "The UniFi gateway gives out addresses", Wanted: "Only this firewall does",
				Why:  "Devices that get their settings from the gateway use its DNS and its way to the internet, and not this firewall",
				Risk: "Devices get other addresses", Careful: true, Fix: u.put("networkconf", n.ID, map[string]any{"dhcpd_enabled": false})})
		}
		if !n.Guard || !slices.Contains([]string{n.Server1, n.Server2, n.Server3}, mine) {
			now := "Any device can act as a DHCP server"
			change := map[string]any{"dhcpguard_enabled": true, "dhcpd_ip_1": mine}
			if n.Guard {
				now = "Allows " + or(n.Server1, "no server")
				// Those that were allowed stay allowed, as far as there is room.
				change["dhcpd_ip_2"], change["dhcpd_ip_3"] = n.Server1, n.Server2
			}
			out = append(out, Finding{ID: fmt.Sprintf("dhcp-guard-%d", n.vlan()), Title: "Protection against strange DHCP servers in " + where, Now: now, Wanted: "Only " + mine + ", this firewall",
				Why:  "Another DHCP server, such as a router that someone plugs in, can lead devices around the firewall",
				Risk: "Another DHCP server that you use on purpose in this network stops working", Fix: u.put("networkconf", n.ID, change)})
		}
	}
	devices, err := u.devices(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		if d.Config.Type != "static" || w.DNS == "" || d.Config.DNS1 == w.DNS {
			continue
		}
		// The address and the rest of a fixed configuration must stay.
		var raw []struct {
			ID     string         `json:"_id"`
			Config map[string]any `json:"config_network"`
		}
		if err := u.data(ctx, http.MethodGet, u.of("/stat/device/"+url.PathEscape(d.MAC)), nil, &raw); err != nil {
			return nil, err
		}
		if len(raw) == 0 || raw[0].Config == nil {
			continue
		}
		change := maps.Clone(raw[0].Config)
		change["dns1"] = w.DNS
		out = append(out, Finding{ID: "dns-" + mac(d.MAC), Title: "DNS server of " + or(d.Name, d.Model), Now: or(d.Config.DNS1, "None"), Wanted: w.DNS,
			Why: "It has a fixed address, so it does not learn the DNS server from the firewall. It then finds names of your own network, and DNS filtering covers it",
			Fix: u.put("device", d.ID, map[string]any{"config_network": change})})
	}
	return out, nil
}

func (u *unifi) AddNetwork(ctx context.Context, f Facts, w Want, n Wanted) error {
	if u.key != nil {
		return u.key.AddNetwork(ctx, f, w, n) // official, so less likely to change
	}
	body := map[string]any{"name": n.Name, "purpose": "vlan-only", "vlan_enabled": true, "vlan": n.VLAN, "enabled": true}
	if n.DHCP && n.Address.IsValid() {
		body["dhcpguard_enabled"], body["dhcpd_ip_1"] = true, n.Address.Addr().String()
	}
	return u.data(ctx, http.MethodPost, u.of("/rest/networkconf"), body, nil)
}

func (u *unifi) SetPort(ctx context.Context, f Facts, equipment, port string, vlan int) error {
	n := f.network(vlan)
	if n == nil {
		return fmt.Errorf("the controller does not know %s", vlanName(vlan))
	}
	index, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("there is no port %q", port)
	}
	devices, err := u.devices(ctx)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if mac(d.MAC) != mac(equipment) {
			continue
		}
		// The list is written as a whole, so the other ports go back as they were.
		all, found := []map[string]any{}, false
		for _, raw := range d.Overrides {
			var o map[string]any
			if err := json.Unmarshal(raw, &o); err != nil {
				return errors.New("the settings of the ports are not readable")
			}
			if o["port_idx"] == float64(index) {
				if o["portconf_id"] != nil && o["portconf_id"] != "" {
					return errors.New("this port uses a port profile. Change the profile in the controller")
				}
				o["native_networkconf_id"], found = n.ID, true
			}
			all = append(all, o)
		}
		if !found {
			all = append(all, map[string]any{"port_idx": index, "native_networkconf_id": n.ID})
		}
		return u.put("device", d.ID, map[string]any{"port_overrides": all})(ctx)
	}
	return fmt.Errorf("there is no switch %s", equipment)
}

func (u *unifi) SetWifi(ctx context.Context, f Facts, id string, vlan int) error {
	n := f.network(vlan)
	if n == nil {
		return fmt.Errorf("the controller does not know %s", vlanName(vlan))
	}
	return u.put("wlanconf", id, map[string]any{"networkconf_id": n.ID})(ctx)
}

func (u *unifi) Block(ctx context.Context, m string, on bool) error {
	cmd := "unblock-sta"
	if on {
		cmd = "block-sta"
	}
	return u.data(ctx, http.MethodPost, u.of("/cmd/stamgr"), map[string]any{"cmd": cmd, "mac": m}, nil)
}

// unifiOff tells whether a port is off. UniFi has no such setting: its web pages
// let in only the devices on a list, and leave the list empty.
func unifiOff(port map[string]any) bool {
	secured, _ := port["port_security_enabled"].(bool)
	list, _ := port["port_security_mac_address"].([]any)
	return secured && len(list) == 0 || text(port, "forward") == "disabled"
}

func (u *unifi) Switch(ctx context.Context, _ Facts, i Interface, on bool) error {
	if i.Wifi != "" {
		return u.put("wlanconf", i.Wifi, map[string]any{"enabled": on})(ctx)
	}
	index, err := strconv.Atoi(i.Port)
	if err != nil {
		return fmt.Errorf("there is no port %q", i.Port)
	}
	devices, err := u.devices(ctx)
	if err != nil {
		return err
	}
	at := slices.IndexFunc(devices, func(d unifiDevice) bool { return mac(d.MAC) == i.Equipment })
	if at < 0 {
		return fmt.Errorf("there is no switch %s", i.Equipment)
	}
	// The list is written as a whole, so the other ports go back as they were.
	all, port := []map[string]any{}, map[string]any(nil)
	for _, raw := range devices[at].Overrides {
		var o map[string]any
		if err := json.Unmarshal(raw, &o); err != nil {
			return errors.New("the settings of the ports are not readable")
		}
		if o["port_idx"] == float64(index) {
			port = o
		}
		all = append(all, o)
	}
	if port == nil {
		port = map[string]any{"port_idx": index}
		for _, p := range devices[at].Ports {
			if p.Index == index && p.Profile != "" {
				port["portconf_id"] = p.Profile
			}
		}
		all = append(all, port)
	}
	if list, _ := port["port_security_mac_address"].([]any); len(list) > 0 && !on {
		return errors.New("only some devices may use this port, and turning it off would lose that list. Turn it off in the controller")
	}
	if !on {
		port["port_security_enabled"] = true
	} else {
		port["port_security_enabled"] = false
		if text(port, "native_networkconf_id") == "" && text(port, "tagged_vlan_mgmt") == "block_all" {
			// The web pages also take the port out of every network.
			for _, k := range []string{"excluded_networkconf_ids", "forward", "native_networkconf_id", "voice_networkconf_id"} {
				delete(port, k)
			}
			port["tagged_vlan_mgmt"] = "auto"
		} else if text(port, "forward") == "disabled" {
			port["forward"] = "all"
		}
	}
	return u.put("device", devices[at].ID, map[string]any{"port_overrides": all})(ctx)
}

func (u *unifi) Restart(ctx context.Context, e Equipment) error {
	return u.data(ctx, http.MethodPost, u.of("/cmd/devmgr"), map[string]any{"cmd": "restart", "mac": e.MAC, "reboot_type": "soft"}, nil)
}
