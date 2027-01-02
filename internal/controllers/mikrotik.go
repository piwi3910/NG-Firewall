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

// mikrotik uses the REST API of one device with RouterOS 7. All its values are
// text.
type mikrotik struct{ *caller }

type row map[string]string

func (r row) on(key string) bool { return r[key] == "true" || r[key] == "yes" }

func (r row) list(key string) []string {
	return slices.DeleteFunc(strings.Split(r[key], ","), func(s string) bool { return strings.TrimSpace(s) == "" })
}

// ours marks what the firewall made on the device.
const ours = "Kuvryn Guard"

// isOurs also knows the marks from before the product had its name.
func isOurs(comment string) bool {
	return strings.HasPrefix(comment, ours) || strings.HasPrefix(comment, "NG Firewall")
}

func openMikrotik(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	r, _ := http.NewRequest(http.MethodGet, call.base, nil)
	r.SetBasicAuth(model.Str(c.Username), model.Str(c.Password))
	call.header.Set("Authorization", r.Header.Get("Authorization"))
	m := &mikrotik{call}
	about, err := m.one(ctx, "/system/resource")
	switch {
	case refused(err, 401):
		return nil, errors.New("the switch refused the user name or password. The group of the user needs the rights read, write, api and rest-api")
	case refused(err, 404):
		return nil, errors.New("this device has no REST API. It needs RouterOS 7, and SwOS does not have one")
	case err != nil:
		return nil, err
	case about["version"] == "":
		return nil, errors.New("the answer is not from such a controller. Check the address and the type")
	}
	return m, nil
}

func (m *mikrotik) Close() { m.close() }

// one reads a menu with one set of values.
func (m *mikrotik) one(ctx context.Context, menu string) (row, error) {
	var out row
	return out, m.do(ctx, http.MethodGet, "/rest"+menu, nil, &out)
}

// rows reads a menu with entries.
func (m *mikrotik) rows(ctx context.Context, menu string) ([]row, error) {
	var out []row
	return out, m.do(ctx, http.MethodGet, "/rest"+menu, nil, &out)
}

// maybe is rows for a menu that not every device has.
func (m *mikrotik) maybe(ctx context.Context, menu string) ([]row, error) {
	out, err := m.rows(ctx, menu)
	if refused(err, 400, 404, 500) {
		return nil, nil
	}
	return out, err
}

func (m *mikrotik) set(menu string, change row) func(context.Context) error {
	return func(ctx context.Context) error { return m.do(ctx, http.MethodPost, "/rest"+menu+"/set", change, nil) }
}

func (m *mikrotik) patch(ctx context.Context, menu, id string, change row) error {
	// RouterOS wants the star of an ID as it is.
	return m.do(ctx, http.MethodPatch, "/rest"+menu+"/"+strings.ReplaceAll(url.PathEscape(id), "%2A", "*"), change, nil)
}

func (m *mikrotik) add(ctx context.Context, menu string, entry row) error {
	return m.do(ctx, http.MethodPut, "/rest"+menu, entry, nil)
}

// switching is what the bridges of the device do.
type switching struct {
	bridges, ports, vlans, hosts []row
}

func (m *mikrotik) switching(ctx context.Context) (s switching, err error) {
	for menu, to := range map[string]*[]row{"/interface/bridge": &s.bridges, "/interface/bridge/port": &s.ports, "/interface/bridge/vlan": &s.vlans, "/interface/bridge/host": &s.hosts} {
		if *to, err = m.rows(ctx, menu); err != nil {
			return s, err
		}
	}
	return s, nil
}

func hostPort(h row) string { return cmp.Or(h["on-interface"], h["interface"]) }

// toward finds the port that leads to the firewall.
func (s switching) toward(macs []string) (bridge, port string) {
	for _, h := range s.hosts {
		if !h.on("local") && slices.Contains(macs, mac(h["mac-address"])) {
			return h["bridge"], hostPort(h)
		}
	}
	return "", ""
}

func hasVLAN(list string, vlan int) bool {
	for _, p := range strings.Split(list, ",") {
		a, b, isRange := strings.Cut(strings.TrimSpace(p), "-")
		from, err := strconv.Atoi(a)
		to := from
		if isRange {
			to, _ = strconv.Atoi(b)
		}
		if err == nil && from <= vlan && vlan <= to {
			return true
		}
	}
	return false
}

// trunks are ports that carry some VLAN with its number.
func (s switching) trunks(bridge string) []string {
	var out []string
	for _, v := range s.vlans {
		if v["bridge"] != bridge || v.on("dynamic") {
			continue
		}
		for _, p := range v.list("tagged") {
			if p != bridge && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

func (m *mikrotik) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "RouterOS"}
	about, err := m.one(ctx, "/system/resource")
	if err != nil {
		return f, err
	}
	f.Version, _, _ = strings.Cut(about["version"], " ")
	id, err := m.one(ctx, "/system/identity")
	if err != nil {
		return f, err
	}
	s, err := m.switching(ctx)
	if err != nil {
		return f, err
	}
	ports, err := m.rows(ctx, "/interface/ethernet")
	if err != nil {
		return f, err
	}
	all, err := m.maybe(ctx, "/interface")
	if err != nil {
		return f, err
	}
	off := map[string]bool{}
	for _, i := range all {
		off[i["name"]] = i.on("disabled")
	}
	e := Equipment{CanRestart: true, Name: or(id["name"], "MikroTik"), Model: about["board-name"], Version: f.Version, Kind: api.ControllerEquipmentKindSwitch, Up: true}
	if len(s.bridges) > 0 {
		e.MAC = mac(s.bridges[0]["mac-address"])
	}
	if e.MAC == "" && len(ports) > 0 {
		e.MAC = mac(ports[0]["mac-address"])
	}
	var wireless []row
	for _, menu := range []string{"/interface/wifi", "/interface/wireless"} {
		rs, err := m.maybe(ctx, menu)
		if err != nil {
			return f, err
		}
		wireless = append(wireless, rs...)
	}
	ssid := map[string]string{}
	for _, w := range wireless {
		ssid[w["name"]] = or(cmp.Or(w["ssid"], w["configuration.ssid"]), w["name"])
	}
	if len(wireless) > 0 && len(ports) <= 5 {
		e.Kind = api.ControllerEquipmentKindAccessPoint
	}
	trunks := map[string]bool{}
	for _, b := range s.bridges {
		for _, p := range s.trunks(b["name"]) {
			trunks[p] = true
		}
	}
	bridged := map[string]int{}
	for _, p := range s.ports {
		v, _ := strconv.Atoi(p["pvid"])
		if v == 1 {
			v = 0
		}
		bridged[p["interface"]] = v
	}
	for _, p := range ports {
		if vlan, ok := bridged[p["name"]]; ok {
			e.Ports = append(e.Ports, Port{ID: p["name"], Name: p["comment"], Up: p.on("running"), VLAN: vlan, Uplink: trunks[p["name"]], CanSwitch: len(all) > 0, Enabled: !off[p["name"]]})
		}
	}
	for _, w := range wireless {
		f.Wifi = append(f.Wifi, Wifi{ID: w["name"], Name: ssid[w["name"]], Enabled: !w.on("disabled"), VLAN: bridged[w["name"]]})
	}
	if f.Interfaces, err = m.interfaces(ctx, e, all, ssid); err != nil {
		return f, err
	}
	f.Equipment = []Equipment{e}
	f.Networks = append(f.Networks, Network{Name: "untagged", VLAN: 0})
	for _, v := range s.vlans {
		if v.on("dynamic") || v.on("disabled") {
			continue
		}
		for _, x := range strings.Split(v["vlan-ids"], ",") {
			a, b, isRange := strings.Cut(strings.TrimSpace(x), "-")
			from, err := strconv.Atoi(a)
			to := from
			if isRange {
				to, _ = strconv.Atoi(b)
			}
			for n := from; err == nil && n <= min(to, 4094); n++ {
				if n > 1 && f.network(n) == nil {
					name := v["comment"]
					if name == "" || from != to {
						name = "vlan" + strconv.Itoa(n)
					}
					f.Networks = append(f.Networks, Network{ID: v[".id"], Name: name, VLAN: n})
				}
			}
		}
	}
	names, addresses := map[string]string{}, map[string]string{}
	leases, err := m.maybe(ctx, "/ip/dhcp-server/lease")
	if err != nil {
		return f, err
	}
	for _, l := range leases {
		names[mac(l["mac-address"])] = l["host-name"]
	}
	arp, err := m.maybe(ctx, "/ip/arp")
	if err != nil {
		return f, err
	}
	for _, a := range arp {
		addresses[mac(a["mac-address"])] = a["address"]
	}
	filters, err := m.maybe(ctx, "/interface/bridge/filter")
	if err != nil {
		return f, err
	}
	blocked := map[string]bool{}
	for _, x := range filters {
		if isOurs(x["comment"]) {
			from, _, _ := strings.Cut(x["src-mac-address"], "/")
			blocked[mac(from)] = true
		}
	}
	for _, h := range s.hosts {
		a := mac(h["mac-address"])
		if h.on("local") || a == "" || slices.ContainsFunc(f.Clients, func(c Client) bool { return c.MAC == a }) {
			continue
		}
		c := Client{MAC: a, Name: names[a], Address: addresses[a], Equipment: e.MAC, Blocked: blocked[a]}
		if n := ssid[hostPort(h)]; n != "" {
			c.Wifi = n
		} else {
			c.Port = hostPort(h)
		}
		f.Clients = append(f.Clients, c)
	}
	near, err := m.maybe(ctx, "/ip/neighbor")
	if err != nil {
		return f, err
	}
	for _, n := range near {
		x := Neighbour{Equipment: e.MAC, MAC: mac(n["mac-address"]), Name: n["identity"], FarPort: n["interface-name"], Model: n["board"], Kind: kindOf(n["system-caps-enabled"])}
		// The port comes together with the bridge it is in.
		for _, p := range strings.Split(n["interface"], ",") {
			if slices.ContainsFunc(e.Ports, func(q Port) bool { return q.ID == p }) {
				x.Port = p
			}
		}
		if x.Kind == "" && n["platform"] == "MikroTik" {
			x.Kind = api.ControllerEquipmentKindOther
		}
		f.Neighbours = append(f.Neighbours, x)
	}
	return f, nil
}

func (m *mikrotik) Check(ctx context.Context, f Facts, w Want) ([]Finding, error) {
	out := missing(m, f, w)
	s, err := m.switching(ctx)
	if err != nil {
		return nil, err
	}
	bridge, uplink := s.toward(w.MACs)

	lldp, err := m.one(ctx, "/ip/neighbor/discovery-settings")
	if err != nil {
		return nil, err
	}
	const seen = "The firewall then sees at which port the switch is, and the map shows it"
	if !slices.Contains(lldp.list("protocol"), "lldp") {
		out = append(out, Finding{ID: "lldp", Title: "LLDP", Now: "Off", Wanted: "On", Why: seen,
			Fix: m.set("/ip/neighbor/discovery-settings", row{"protocol": strings.Join(append(lldp.list("protocol"), "lldp"), ",")})})
	}
	if lldp["mode"] == "rx-only" {
		out = append(out, Finding{ID: "lldp-send", Title: "LLDP only listens", Now: "The switch does not say who it is", Wanted: "It sends and listens", Why: seen,
			Fix: m.set("/ip/neighbor/discovery-settings", row{"mode": "tx-and-rx"})})
	}
	switch list := lldp["discover-interface-list"]; list {
	case "all", "static", "":
	case "none":
		out = append(out, Finding{ID: "lldp-ports", Title: "Ports with LLDP", Now: "None", Wanted: "All fixed ports", Why: seen,
			Risk: "The switch also tells its name and version at the other ports", Fix: m.set("/ip/neighbor/discovery-settings", row{"discover-interface-list": "static"})})
	default:
		members, err := m.rows(ctx, "/interface/list/member")
		if err != nil {
			return nil, err
		}
		has := slices.ContainsFunc(members, func(x row) bool {
			return x["list"] == list && !x.on("disabled") && (x["interface"] == uplink || x["interface"] == bridge)
		})
		if uplink != "" && !has && !strings.HasPrefix(list, "!") {
			out = append(out, Finding{ID: "lldp-ports", Title: "LLDP at the port to the firewall", Now: "Not in the interface list " + list, Wanted: uplink + " in the list " + list, Why: seen,
				Risk: "Firewall rules of the switch that use this list then cover the port too", Careful: true,
				Fix: func(ctx context.Context) error {
					return m.add(ctx, "/interface/list/member", row{"list": list, "interface": uplink, "comment": ours})
				}})
		}
	}

	dns, err := m.one(ctx, "/ip/dns")
	if err != nil {
		return nil, err
	}
	if now := dns.list("servers"); w.DNS != "" && (len(now) != 1 || now[0] != w.DNS) {
		shown := or(strings.Join(now, ", "), "None")
		if len(now) == 0 && dns["dynamic-servers"] != "" {
			shown = "From DHCP: " + dns["dynamic-servers"]
		}
		if len(now) > 0 || dns["dynamic-servers"] != w.DNS {
			out = append(out, Finding{ID: "dns", Title: "DNS server", Now: shown, Wanted: w.DNS,
				Why: "The switch then finds names of your own network, and DNS filtering covers it", Fix: m.set("/ip/dns", row{"servers": w.DNS})})
		}
	}
	ntp, err := m.one(ctx, "/system/ntp/client")
	if err != nil {
		return nil, err
	}
	if w.Time != "" && (!ntp.on("enabled") || !slices.Contains(ntp.list("servers"), w.Time)) {
		now := "Off"
		if ntp.on("enabled") {
			now = or(ntp["servers"], "No server")
		}
		out = append(out, Finding{ID: "time", Title: "Time server", Now: now, Wanted: w.Time,
			Why: "With one clock, the logs of the firewall and the switch fit together. Without one, the switch starts in 1970 after a power cut",
			Fix: m.set("/system/ntp/client", row{"enabled": "yes", "servers": w.Time})})
	}
	clock, err := m.one(ctx, "/system/clock")
	if err != nil {
		return nil, err
	}
	if w.Timezone != "" && clock["time-zone-name"] != w.Timezone {
		out = append(out, Finding{ID: "timezone", Title: "Time zone", Now: or(clock["time-zone-name"], "Not set"), Wanted: w.Timezone,
			Why: "Schedules and logs then show the same time as those of the firewall", Fix: m.set("/system/clock", row{"time-zone-name": w.Timezone, "time-zone-autodetect": "no"})})
	}

	// Out of the box, a MikroTik is a router of its own.
	servers, err := m.maybe(ctx, "/ip/dhcp-server")
	if err != nil {
		return nil, err
	}
	for _, d := range servers {
		if d.on("disabled") {
			continue
		}
		out = append(out, Finding{ID: "dhcp-" + d["name"], Title: "DHCP server on " + d["interface"], Now: "The switch gives out addresses", Wanted: "Only this firewall does",
			Why:  "Devices that get their settings from the switch use its DNS and its way to the internet, and not this firewall",
			Risk: "Devices get other addresses. Keep it if the switch serves a network that this firewall does not know", Careful: true,
			Fix: func(ctx context.Context) error {
				return m.patch(ctx, "/ip/dhcp-server", d[".id"], row{"disabled": "yes"})
			}})
	}
	nat, err := m.maybe(ctx, "/ip/firewall/nat")
	if err != nil {
		return nil, err
	}
	for _, n := range nat {
		if n["action"] != "masquerade" || n.on("disabled") {
			continue
		}
		out = append(out, Finding{ID: "nat-" + strings.TrimPrefix(n[".id"], "*"), Title: "Address translation", Now: "The switch hides devices behind its own address", Wanted: "Off",
			Why:  "The firewall sees one device instead of all that are behind the switch, so policies and logs cannot tell them apart",
			Risk: "Networks that only the switch knows need a route on the firewall first, or they lose the internet", Careful: true,
			Fix: func(ctx context.Context) error {
				return m.patch(ctx, "/ip/firewall/nat", n[".id"], row{"disabled": "yes"})
			}})
	}

	for _, b := range s.bridges {
		name := b["name"]
		if bridge != "" && name != bridge {
			continue
		}
		if !b.on("vlan-filtering") && slices.ContainsFunc(w.Networks, func(n Wanted) bool { return n.VLAN > 0 }) {
			out = append(out, Finding{ID: "vlan-filtering-" + name, Title: "VLANs are not kept apart on " + name, Now: "VLAN filtering is off",
				Wanted: "On. Check the VLAN table and the VLAN of the management address first, then turn it on in WinBox with safe mode, which undoes it when you lose the connection",
				Why:    "As long as it is off, the switch passes every VLAN to every port, and the VLAN of a port has no effect"})
		}
		if b.on("dhcp-snooping") || uplink == "" || !slices.ContainsFunc(w.Networks, func(n Wanted) bool { return n.DHCP }) {
			continue
		}
		port := slices.IndexFunc(s.ports, func(p row) bool { return p["interface"] == uplink })
		if port < 0 {
			continue
		}
		out = append(out, Finding{ID: "dhcp-guard-" + name, Title: "Protection against strange DHCP servers", Now: "Any device can act as a DHCP server", Wanted: "Only what is behind " + uplink + ", the port to this firewall",
			Why:  "Another DHCP server, such as a router that someone plugs in, can lead devices around the firewall",
			Risk: "Another DHCP server that you use on purpose stops working. Some models then switch more slowly, because their processor has to help", Careful: true,
			Fix: func(ctx context.Context) error {
				// The other way round, nobody gets an address in between.
				if err := m.patch(ctx, "/interface/bridge/port", s.ports[port][".id"], row{"trusted": "yes"}); err != nil {
					return err
				}
				return m.patch(ctx, "/interface/bridge", b[".id"], row{"dhcp-snooping": "yes"})
			}})
	}
	return out, nil
}

func (m *mikrotik) AddNetwork(ctx context.Context, _ Facts, w Want, n Wanted) error {
	s, err := m.switching(ctx)
	if err != nil {
		return err
	}
	bridge, uplink := s.toward(w.MACs)
	if uplink == "" {
		return errors.New("the switch does not see this firewall at any port, so it is not clear which port has to carry the VLAN")
	}
	tagged := []string{uplink}
	for _, p := range s.trunks(bridge) {
		if p != uplink {
			tagged = append(tagged, p)
		}
	}
	return m.add(ctx, "/interface/bridge/vlan", row{"bridge": bridge, "vlan-ids": strconv.Itoa(n.VLAN), "tagged": strings.Join(tagged, ","), "comment": n.Name})
}

// move gives a port or wireless interface another VLAN. An untagged member of
// a VLAN follows its number by itself.
func (m *mikrotik) move(ctx context.Context, f Facts, name string, vlan int) error {
	if f.network(vlan) == nil {
		return fmt.Errorf("the switch does not know %s", vlanName(vlan))
	}
	s, err := m.switching(ctx)
	if err != nil {
		return err
	}
	for _, p := range s.ports {
		if p["interface"] != name {
			continue
		}
		for _, v := range s.vlans {
			if !v.on("dynamic") && slices.Contains(v.list("untagged"), name) && !hasVLAN(v["vlan-ids"], max(vlan, 1)) {
				rest := slices.DeleteFunc(v.list("untagged"), func(x string) bool { return x == name })
				if err := m.patch(ctx, "/interface/bridge/vlan", v[".id"], row{"untagged": strings.Join(rest, ",")}); err != nil {
					return err
				}
			}
		}
		return m.patch(ctx, "/interface/bridge/port", p[".id"], row{"pvid": strconv.Itoa(max(vlan, 1))})
	}
	return fmt.Errorf("%s is not in a bridge", name)
}

func (m *mikrotik) SetPort(ctx context.Context, f Facts, _, port string, vlan int) error {
	return m.move(ctx, f, port, vlan)
}

func (m *mikrotik) SetWifi(ctx context.Context, f Facts, id string, vlan int) error {
	return m.move(ctx, f, id, vlan)
}

// Block uses the filter of the bridge. The switch chip has rules of its own,
// which also stop what it forwards without its processor.
func (m *mikrotik) Block(ctx context.Context, addr string, on bool) error {
	comment := ours + " blocks " + mac(addr)
	marked := func(r row) bool { return isOurs(r["comment"]) && strings.HasSuffix(r["comment"], " blocks "+mac(addr)) }
	chips, err := m.maybe(ctx, "/interface/ethernet/switch")
	if err != nil {
		return err
	}
	menus := map[string][]row{"/interface/bridge/filter": nil}
	for _, chain := range []string{"forward", "input"} {
		menus["/interface/bridge/filter"] = append(menus["/interface/bridge/filter"], row{"chain": chain, "src-mac-address": mac(addr) + "/FF:FF:FF:FF:FF:FF", "action": "drop", "comment": comment})
	}
	for _, c := range chips {
		menus["/interface/ethernet/switch/rule"] = append(menus["/interface/ethernet/switch/rule"], row{"switch": c["name"], "src-mac-address": mac(addr) + "/FF:FF:FF:FF:FF:FF", "new-dst-ports": "", "comment": comment})
	}
	var failure error
	worked := false
	for menu, entries := range menus {
		now, err := m.maybe(ctx, menu)
		if err != nil {
			return err
		}
		for _, r := range now {
			if marked(r) && !on {
				if err := m.do(ctx, http.MethodDelete, "/rest"+menu+"/"+r[".id"], nil, nil); err != nil {
					return err
				}
			}
		}
		if !on || slices.ContainsFunc(now, marked) {
			worked = true
			continue
		}
		for _, e := range entries {
			// Not every chip has rules. One of the two ways is enough to go on.
			if err := m.add(ctx, menu, e); err != nil {
				failure = err
			} else {
				worked = true
			}
		}
	}
	if !worked {
		return failure
	}
	return nil
}

// interfaces lists those that are neither a port of a bridge nor wireless.
func (m *mikrotik) interfaces(ctx context.Context, e Equipment, all []row, ssid map[string]string) ([]Interface, error) {
	own, err := m.maybe(ctx, "/ip/address")
	if err != nil {
		return nil, err
	}
	vlans, err := m.maybe(ctx, "/interface/vlan")
	if err != nil {
		return nil, err
	}
	// Without the interface with this address, and those below it, nobody
	// could turn it on again.
	here, at := map[string]bool{}, m.addresses(ctx)
	for _, a := range own {
		if ip, _, _ := strings.Cut(a["address"], "/"); slices.Contains(at, ip) {
			here[a["interface"]] = true
		}
	}
	for range vlans {
		for _, v := range vlans {
			if here[v["name"]] {
				here[v["interface"]] = true
			}
		}
	}
	var out []Interface
	for _, i := range all {
		name, kind := i["name"], i["type"]
		port := slices.ContainsFunc(e.Ports, func(p Port) bool { return p.ID == name })
		if _, air := ssid[name]; air || port || i.on("dynamic") || kind == "loopback" {
			continue
		}
		x := Interface{ID: name, Name: name, Kind: api.ControllerInterfaceKindNetwork, Equipment: e.MAC, Enabled: !i.on("disabled"), Up: model.Ptr(i.on("running"))}
		switch {
		case kind == "ether":
			x.Kind = api.ControllerInterfaceKindPort
		case kind == "lte" || strings.HasPrefix(kind, "ppp-"):
			x.Kind = api.ControllerInterfaceKindMobile
		case slices.ContainsFunc([]string{"wg", "wireguard", "l2tp", "pptp", "sstp", "ovpn", "ipip", "gre", "eoip", "zerotier", "vxlan"}, func(p string) bool { return strings.HasPrefix(kind, p) }):
			x.Kind = api.ControllerInterfaceKindVpn
		}
		if here[name] {
			x.Locked = lockedAddress
		}
		out = append(out, x)
	}
	return out, nil
}

func (m *mikrotik) Switch(ctx context.Context, _ Facts, i Interface, on bool) error {
	name := i.ID
	if i.Port != "" {
		name = i.Port
	} else if i.Wifi != "" {
		name = i.Wifi
	}
	all, err := m.rows(ctx, "/interface")
	if err != nil {
		return err
	}
	for _, r := range all {
		if r["name"] == name {
			return m.patch(ctx, "/interface", r[".id"], row{"disabled": map[bool]string{true: "no", false: "yes"}[on]})
		}
	}
	return fmt.Errorf("there is no interface %s", name)
}

func (m *mikrotik) Restart(ctx context.Context, _ Equipment) error {
	err := restarting(m.do(ctx, http.MethodPost, "/rest/system/reboot", row{}, nil))
	if refused(err, 401, 403) {
		return errors.New("the user may not restart the device. Its group needs the right reboot")
	}
	return err
}
