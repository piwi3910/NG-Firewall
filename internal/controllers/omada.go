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
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// omada uses the Open API of TP-Link Omada.
type omada struct {
	*caller
	id, site, version string
}

func openOmada(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	o := &omada{caller: call}
	var info struct{ OmadacID, ControllerVer string }
	if err := o.ask(ctx, http.MethodGet, "/api/info", nil, &info); err != nil {
		return nil, err
	}
	if info.OmadacID == "" {
		return nil, errors.New("the answer is not from such a controller. Check the address and the type")
	}
	o.id, o.version = info.OmadacID, info.ControllerVer
	if model.Str(c.ClientId) == "" {
		call.header.Set("Authorization", "Bearer "+model.Str(c.Key))
	} else {
		var t struct{ AccessToken string }
		if err := o.ask(ctx, http.MethodPost, "/openapi/authorize/token?grant_type=client_credentials",
			map[string]any{"omadacId": o.id, "client_id": model.Str(c.ClientId), "client_secret": model.Str(c.Key)}, &t); err != nil {
			return nil, err
		}
		call.header.Set("Authorization", "AccessToken="+t.AccessToken)
	}
	var sites []struct{ SiteID, ID, Name string }
	if err := o.list(ctx, "/openapi/v1/"+url.PathEscape(o.id)+"/sites", &sites); err != nil {
		return nil, err
	}
	want := model.Str(c.Site)
	for _, s := range sites {
		if want == "" || s.Name == want {
			o.site = cmp.Or(s.SiteID, s.ID)
			break
		}
	}
	if o.site == "" {
		return nil, fmt.Errorf("the controller has no site %q that this key may see", want)
	}
	return o, nil
}

func (o *omada) Close() { o.close() }

// ask is do for answers in the wrapping of Omada.
func (o *omada) ask(ctx context.Context, method, path string, in, out any) error {
	var a struct {
		ErrorCode int
		Msg       string
		Result    json.RawMessage
	}
	err := o.do(ctx, method, path, in, &a)
	switch {
	case refused(err, 401, 403):
		return errors.New("the controller refused the key. It needs full access to change something")
	case err != nil:
		return err
	case a.ErrorCode != 0:
		return fmt.Errorf("the controller refused: %s (%d)", or(a.Msg, "no reason given"), a.ErrorCode)
	case out == nil || len(a.Result) == 0:
		return nil
	}
	if json.Unmarshal(a.Result, out) != nil {
		return errors.New("the answer is not from such a controller. Check the address and the type")
	}
	return nil
}

func (o *omada) of(version, path string) string {
	return "/openapi/" + version + "/" + url.PathEscape(o.id) + "/sites/" + url.PathEscape(o.site) + path
}

// list reads all pages of a list.
func (o *omada) list(ctx context.Context, path string, out any) error {
	const size = 100
	all := []json.RawMessage{}
	for page := 1; page <= 200; page++ {
		var p struct {
			TotalRows int
			Data      []json.RawMessage
		}
		if err := o.ask(ctx, http.MethodGet, fmt.Sprintf("%s?page=%d&pageSize=%d", path, page, size), nil, &p); err != nil {
			return err
		}
		all = append(all, p.Data...)
		if len(p.Data) < size || len(all) >= p.TotalRows {
			break
		}
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// omadaMAC writes a hardware address the way of Omada.
func omadaMAC(s string) string { return strings.ToUpper(strings.ReplaceAll(mac(s), ":", "-")) }

func num(v any) int {
	f, _ := v.(float64)
	return int(f)
}

func (o *omada) networks(ctx context.Context) ([]map[string]any, error) {
	var out []map[string]any
	return out, o.list(ctx, o.of("v1", "/lan-networks"), &out)
}

// omadaVLAN is the number of a network. The first network has number 1, and
// its devices send none.
func omadaVLAN(n map[string]any) int {
	v := num(n["vlan"])
	if p, _ := n["primary"].(bool); p || v == 1 {
		return 0
	}
	return v
}

func omadaDHCP(n map[string]any) bool {
	s, _ := n["dhcpSettingsVO"].(map[string]any)
	on, _ := s["enable"].(bool)
	return on
}

func (o *omada) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "Omada", Version: o.version}
	nets, err := o.networks(ctx)
	if err != nil {
		return f, err
	}
	for _, n := range nets {
		f.Networks = append(f.Networks, Network{ID: text(n, "id"), Name: text(n, "name"), VLAN: omadaVLAN(n)})
	}
	var devices []omadaDevice
	if err := o.list(ctx, o.of("v1", "/devices"), &devices); err != nil {
		return f, err
	}
	profiles := map[string]int{}
	if slices.ContainsFunc(devices, func(d omadaDevice) bool { return d.Type == "switch" }) {
		// A key may lack the right for this, and the rest works without.
		all, err := o.profiles(ctx)
		if isLost(err) {
			return f, err
		}
		for _, p := range all {
			for _, n := range f.Networks {
				if p.Flag == 1 && p.NativeNetworkID == n.ID {
					profiles[p.ID] = n.VLAN
				}
			}
		}
	}
	for _, d := range devices {
		e := Equipment{CanRestart: true, MAC: mac(d.Mac), Name: or(d.Name, d.Model), Model: d.Model, Address: d.IP, Version: d.FirmwareVersion, Up: d.Status == 1, Above: mac(d.UplinkDeviceMac), AbovePort: d.UplinkDevicePort, Kind: api.ControllerEquipmentKindOther}
		switch d.Type {
		case "switch":
			e.Kind = api.ControllerEquipmentKindSwitch
			if e.Ports, err = o.ports(ctx, e.MAC, profiles); err != nil {
				return f, err
			}
		case "ap":
			e.Kind = api.ControllerEquipmentKindAccessPoint
		case "gateway":
			e.Kind = api.ControllerEquipmentKindGateway
		}
		f.Equipment = append(f.Equipment, e)
	}
	var clients []struct {
		Mac, Name, HostName, IP, Ssid, ApMac, SwitchMac string
		Wireless, Blocked                               bool
		Port                                            int
	}
	if err := o.list(ctx, o.of("v1", "/clients"), &clients); err != nil {
		return f, err
	}
	for _, c := range clients {
		x := Client{MAC: mac(c.Mac), Name: cmp.Or(c.Name, c.HostName), Address: c.IP, Blocked: c.Blocked}
		if c.Wireless {
			x.Equipment, x.Wifi = mac(c.ApMac), c.Ssid
		} else {
			x.Equipment = mac(c.SwitchMac)
			if c.Port > 0 {
				x.Port = strconv.Itoa(c.Port)
			}
		}
		f.Clients = append(f.Clients, x)
	}
	var groups []struct{ WlanID, ID string }
	if err := o.ask(ctx, http.MethodGet, o.of("v1", "/wireless-network/wlans"), nil, &groups); err != nil {
		return f, err
	}
	for _, g := range groups {
		group := cmp.Or(g.WlanID, g.ID)
		var ssids []struct {
			SsidID, ID, Name       string
			SsidEnable, VlanEnable bool
			VlanID                 int
		}
		if err := o.list(ctx, o.of("v1", "/wireless-network/wlans/"+url.PathEscape(group)+"/ssids"), &ssids); err != nil {
			return f, err
		}
		for _, s := range ssids {
			w := Wifi{ID: group + "/" + cmp.Or(s.SsidID, s.ID), Name: s.Name, Enabled: s.SsidEnable}
			if s.VlanEnable && s.VlanID > 1 {
				w.VLAN = s.VlanID
			}
			f.Wifi = append(f.Wifi, w)
		}
	}
	return f, nil
}

func (o *omada) Check(ctx context.Context, f Facts, w Want) ([]Finding, error) {
	out := missing(o, f, w)
	var site map[string]any
	if err := o.ask(ctx, http.MethodGet, o.of("v1", ""), nil, &site); err != nil {
		return nil, err
	}
	// Some fields can only be written all together.
	keep := map[string]any{}
	for _, k := range []string{"name", "region", "timeZone", "tagIds", "scenario", "longitude", "latitude", "address", "supportES", "supportL2"} {
		if site[k] != nil {
			keep[k] = site[k]
		}
	}
	var servers []string
	if l, _ := site["ntpServers"].([]any); l != nil {
		for _, x := range l {
			if s, ok := x.(string); ok {
				servers = append(servers, s)
			} else if m, ok := x.(map[string]any); ok {
				servers = append(servers, text(m, "address"))
			}
		}
	}
	if on, _ := site["ntpEnable"].(bool); w.Time != "" && (!on || !slices.Contains(servers, w.Time)) {
		now := "The usual servers of the equipment"
		if on && len(servers) > 0 {
			now = strings.Join(servers, ", ")
		}
		change := maps.Clone(keep)
		change["ntpEnable"], change["ntpServers"] = true, []any{map[string]any{"address": w.Time}}
		out = append(out, Finding{ID: "time", Title: "Time server", Now: now, Wanted: w.Time,
			Why: "With one clock, the logs of the firewall and the equipment fit together. It also works without internet",
			Fix: func(ctx context.Context) error { return o.ask(ctx, http.MethodPut, o.of("v1", ""), change, nil) }})
	}
	if tz := text(site, "timeZone"); w.Timezone != "" && tz != w.Timezone {
		out = append(out, Finding{ID: "timezone", Title: "Time zone", Now: or(tz, "Not set"), Wanted: w.Timezone + ". Choose it in the settings of the site, because Omada has its own names for time zones",
			Why: "Schedules, such as for Wi-Fi, then follow the same time as those of the firewall"})
	}
	var lldp struct{ LLDP map[string]any }
	if err := o.ask(ctx, http.MethodGet, o.of("v1", "/lldp"), nil, &lldp); err != nil {
		return nil, err
	}
	if on, _ := lldp.LLDP["enable"].(bool); !on {
		out = append(out, Finding{ID: "lldp", Title: "LLDP of the access points", Now: "Off", Wanted: "On",
			Why: "Access points then tell the switch and the firewall who they are, so the map shows what is connected where",
			Fix: func(ctx context.Context) error {
				return o.ask(ctx, http.MethodPatch, o.of("v1", "/lldp"), map[string]any{"lldp": map[string]any{"enable": true}}, nil)
			}})
	}
	gateway := slices.ContainsFunc(f.Equipment, func(e Equipment) bool { return e.Kind == api.ControllerEquipmentKindGateway })
	if gateway {
		out = append(out, Finding{ID: "gateway", Title: "An Omada gateway is in this network too", Now: "It routes and filters", Wanted: "Only this firewall does. Take the gateway out",
			Why: "Traffic that goes through the gateway passes this firewall unseen, or gets translated twice"})
	}
	nets, err := o.networks(ctx)
	if err != nil {
		return nil, err
	}
	for _, n := range nets {
		v := omadaVLAN(n)
		i := slices.IndexFunc(w.Networks, func(x Wanted) bool { return x.VLAN == v && x.DHCP && x.Address.IsValid() })
		if i < 0 {
			continue
		}
		mine := w.Networks[i].Address.Addr().String()
		where := fmt.Sprintf("%s (%s)", text(n, "name"), vlanName(v))
		// change writes the network back with other values.
		change := func(set map[string]any) func(context.Context) error {
			body := maps.Clone(n)
			for _, k := range []string{"id", "primary", "portal", "portalId", "portalName", "accessControlRule", "rateLimit", "qosQueueEnable", "queueId"} {
				delete(body, k) // only in answers
			}
			maps.DeleteFunc(body, func(_ string, v any) bool { return v == nil })
			maps.Copy(body, set)
			return func(ctx context.Context) error {
				return o.ask(ctx, http.MethodPatch, o.of("v1", "/lan-networks/"+url.PathEscape(text(n, "id"))), body, nil)
			}
		}
		if omadaDHCP(n) && gateway {
			s := maps.Clone(n["dhcpSettingsVO"].(map[string]any))
			s["enable"] = false
			out = append(out, Finding{ID: fmt.Sprintf("dhcp-%d", v), Title: "Second DHCP server in " + where, Now: "The Omada equipment gives out addresses", Wanted: "Only this firewall does",
				Why:  "Devices that get their settings there use its DNS and its way to the internet, and not this firewall",
				Risk: "Devices get other addresses", Careful: true, Fix: change(map[string]any{"dhcpSettingsVO": s})})
		}
		guard, _ := n["dhcpGuard"].(map[string]any)
		on, _ := guard["enable"].(bool)
		if first, second := text(guard, "dhcpSvr1"), text(guard, "dhcpSvr2"); !on || mine != first && mine != second {
			now, next := "Any device can act as a DHCP server", map[string]any{"enable": true, "mode": 2, "dhcpSvr1": mine}
			if on {
				now = "Allows " + or(first, "no server")
				if first != "" {
					next["dhcpSvr2"] = first
				}
			}
			out = append(out, Finding{ID: fmt.Sprintf("dhcp-guard-%d", v), Title: "Protection against strange DHCP servers in " + where, Now: now, Wanted: "Only " + mine + ", this firewall",
				Why:  "Another DHCP server, such as a router that someone plugs in, can lead devices around the firewall",
				Risk: "Another DHCP server that you use on purpose in this network stops working", Fix: change(map[string]any{"dhcpGuard": next})})
		}
	}
	return out, nil
}

func (o *omada) AddNetwork(ctx context.Context, _ Facts, _ Want, n Wanted) error {
	// Purpose 0 is a VLAN without an address of the equipment.
	body := map[string]any{"name": n.Name, "purpose": 0, "vlan": n.VLAN, "igmpSnoopEnable": false}
	if n.DHCP && n.Address.IsValid() {
		body["dhcpGuard"] = map[string]any{"enable": true, "mode": 2, "dhcpSvr1": n.Address.Addr().String()}
	}
	return o.ask(ctx, http.MethodPost, o.of("v1", "/lan-networks"), body, nil)
}

func (o *omada) SetPort(ctx context.Context, f Facts, equipment, port string, vlan int) error {
	n := f.network(vlan)
	if n == nil {
		return fmt.Errorf("the controller does not know %s", vlanName(vlan))
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("there is no port %q", port)
	}
	profiles, err := o.profiles(ctx)
	if err != nil {
		return err
	}
	for _, p := range profiles {
		// Omada makes a profile for each network by itself.
		if p.Flag == 1 && p.NativeNetworkID == n.ID {
			return o.ask(ctx, http.MethodPut, o.of("v1", "/switches/"+omadaMAC(equipment)+"/ports/"+port+"/profile"), map[string]any{"profileId": p.ID}, nil)
		}
	}
	return fmt.Errorf("the controller has no port profile for %s", vlanName(vlan))
}

func (o *omada) SetWifi(ctx context.Context, _ Facts, id string, vlan int) error {
	group, ssid, ok := strings.Cut(id, "/")
	if !ok {
		return fmt.Errorf("there is no Wi-Fi network %q", id)
	}
	path := "/wireless-network/wlans/" + url.PathEscape(group) + "/ssids/" + url.PathEscape(ssid)
	var now map[string]any
	if err := o.ask(ctx, http.MethodGet, o.of("v1", path), nil, &now); err != nil {
		return err
	}
	body := map[string]any{}
	for _, k := range []string{"name", "band", "autoWanAccess", "guestNetEnable", "security", "oweEnable", "broadcast", "pskSetting", "entSetting", "ppskSetting", "mloEnable", "pmfMode", "enable11r", "hidePwd", "prohibitWifiShare", "showOnScreen", "enhancedIotConnectivity"} {
		if now[k] != nil {
			body[k] = now[k]
		}
	}
	body["vlanEnable"] = vlan > 0
	if vlan > 0 {
		body["vlanId"] = vlan
	}
	return o.ask(ctx, http.MethodPatch, o.of("v1", path+"/update-basic-config"), body, nil)
}

func (o *omada) Block(ctx context.Context, m string, on bool) error {
	what := "/unblock"
	if on {
		what = "/block"
	}
	return o.ask(ctx, http.MethodPost, o.of("v1", "/clients/"+omadaMAC(m)+what), map[string]any{}, nil)
}

type omadaDevice struct {
	Mac, Name, Type, Model, IP, FirmwareVersion string
	Status                                      int
	UplinkDeviceMac, UplinkDevicePort           string
}

// omadaProfile is for ports. Flag 1 is one that Omada made for a network.
type omadaProfile struct {
	ID, NativeNetworkID string
	Flag                int
}

func (o *omada) profiles(ctx context.Context) ([]omadaProfile, error) {
	var out []omadaProfile
	return out, o.list(ctx, o.of("v1", "/lan-profiles"), &out)
}

// ports reads those of a switch. One that is away has none.
func (o *omada) ports(ctx context.Context, own string, profiles map[string]int) ([]Port, error) {
	var in struct {
		PortList []struct {
			Port       int
			Name       string
			Status     int
			ProfileID  string
			UplinkPort bool
			PortStatus struct{ LinkStatus int }
		}
	}
	err := o.ask(ctx, http.MethodGet, o.of("v1", "/switches/"+omadaMAC(own)), nil, &in)
	if err != nil && !isLost(err) {
		return nil, nil
	}
	var out []Port
	for _, p := range in.PortList {
		vlan, known := profiles[p.ProfileID]
		out = append(out, Port{ID: strconv.Itoa(p.Port), Name: p.Name, Up: p.PortStatus.LinkStatus == 1, VLAN: vlan, NoVLAN: !known, Uplink: p.UplinkPort, Leads: p.UplinkPort, CanSwitch: true, Enabled: p.Status == 1})
	}
	return out, err
}

func (o *omada) Switch(ctx context.Context, _ Facts, i Interface, on bool) error {
	if i.Wifi != "" {
		_, ssid, _ := strings.Cut(i.Wifi, "/")
		return o.ask(ctx, http.MethodPatch, o.of("v1", "/wireless-network/ssids/"+url.PathEscape(ssid)+"/enable"), map[string]any{"ssidEnable": on}, nil)
	}
	return o.ask(ctx, http.MethodPut, o.of("v1", "/switches/"+omadaMAC(i.Equipment)+"/ports/"+url.PathEscape(i.Port)+"/status"), map[string]any{"status": map[bool]int{true: 1, false: 0}[on]}, nil)
}

func (o *omada) Restart(ctx context.Context, e Equipment) error {
	return o.ask(ctx, http.MethodPost, o.of("v1", "/devices/"+omadaMAC(e.MAC)+"/reboot"), map[string]any{}, nil)
}
