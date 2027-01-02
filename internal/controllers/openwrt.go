package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// openwrt uses what the web interface of OpenWrt uses: ubus, sent as JSON-RPC.
type openwrt struct {
	*caller
	session string
}

const noSession = "00000000000000000000000000000000"

// ubusError is a call that OpenWrt refused.
type ubusError struct {
	code int
	what string
}

func (e *ubusError) Error() string {
	why := map[int]string{2: "the values are not valid", 3: "it does not know this command", 4: "it does not have this", 5: "there is no answer", 6: "the user may not do this", 7: "it took too long"}[e.code]
	return fmt.Sprintf("the device refused %s: %s", e.what, or(why, "error "+strconv.Itoa(e.code)))
}

func ubusRefused(err error, codes ...int) bool {
	var u *ubusError
	return errors.As(err, &u) && slices.Contains(codes, u.code)
}

func openOpenwrt(ctx context.Context, call *caller, c api.Controller) (Link, error) {
	o := &openwrt{call, noSession}
	var in struct {
		Session string `json:"ubus_rpc_session"`
	}
	err := o.call(ctx, "session", "login", map[string]any{"username": model.Str(c.Username), "password": model.Str(c.Password), "timeout": 3600}, &in)
	switch {
	case ubusRefused(err, 6):
		return nil, errors.New("the device refused the user name or password")
	case refused(err, 404):
		return nil, errors.New("this device has no API. Install LuCI, or the package uhttpd-mod-ubus")
	case err != nil:
		return nil, err
	case in.Session == "":
		return nil, errors.New("the answer is not from such a controller. Check the address and the type")
	}
	o.session = in.Session
	// Without the file from the documentation, only LuCI may do some of this.
	for _, x := range [][2]string{{"network.device", "status"}, {"uci", "get"}, {"uci", "apply"}} {
		var may struct{ Access bool }
		if err := o.call(ctx, "session", "access", map[string]any{"scope": "ubus", "object": x[0], "function": x[1]}, &may); err != nil && !ubusRefused(err, 6) {
			return nil, err
		} else if !may.Access {
			return nil, errors.New("this user may not use the API of the device. Put the file kuvryn-guard.json from the documentation of this firewall there first")
		}
	}
	return o, nil
}

func (o *openwrt) Close() { o.close() }

func (o *openwrt) call(ctx context.Context, object, method string, args map[string]any, out any) error {
	if args == nil {
		args = map[string]any{}
	}
	var answer struct {
		Result []json.RawMessage `json:"result"`
		Error  *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	in := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "call", "params": []any{o.session, object, method, args}}
	if err := o.do(ctx, http.MethodPost, "/ubus", in, &answer); err != nil {
		return err
	}
	what := object + " " + method
	if answer.Error != nil {
		// These are codes of JSON-RPC, the others are of ubus.
		code := map[int]int{-32002: 6, -32000: 4, -32601: 3}[answer.Error.Code]
		return &ubusError{code, what}
	}
	var code int
	if len(answer.Result) == 0 || json.Unmarshal(answer.Result[0], &code) != nil {
		return errors.New("the answer is not from such a controller. Check the address and the type")
	}
	if code != 0 {
		return &ubusError{code, what}
	}
	if out != nil && len(answer.Result) > 1 {
		if err := json.Unmarshal(answer.Result[1], out); err != nil {
			return errors.New("the answer is not from such a controller. Check the address and the type")
		}
	}
	return nil
}

// section is a part of a configuration file. A value is text or a list.
type section map[string]any

func (s section) name() string { return s.text(".name") }
func (s section) kind() string { return s.text(".type") }
func (s section) text(key string) string {
	v, _ := s[key].(string)
	return v
}
func (s section) on(key string) bool {
	return slices.Contains([]string{"1", "on", "true", "yes", "enabled"}, s.text(key))
}

// off is for what is on unless the file says otherwise.
func (s section) off(key string) bool {
	return slices.Contains([]string{"0", "off", "false", "no", "disabled"}, s.text(key))
}

// list reads a list, which can also be written as words.
func (s section) list(key string) []string {
	if t := s.text(key); t != "" {
		return strings.Fields(t)
	}
	var out []string
	l, _ := s[key].([]any)
	for _, v := range l {
		if t, ok := v.(string); ok {
			out = append(out, t)
		}
	}
	return out
}

// sections reads a file in its order. A device without that file has none.
func (o *openwrt) sections(ctx context.Context, file string) ([]section, error) {
	var in struct {
		Values map[string]section `json:"values"`
	}
	if err := o.call(ctx, "uci", "get", map[string]any{"config": file}, &in); err != nil {
		if ubusRefused(err, 4) {
			return nil, nil
		}
		return nil, err
	}
	out := slices.Collect(maps.Values(in.Values))
	slices.SortFunc(out, func(a, b section) int {
		x, _ := a[".index"].(float64)
		y, _ := b[".index"].(float64)
		return int(x - y)
	})
	return out, nil
}

func (o *openwrt) set(ctx context.Context, file, name string, values map[string]any) error {
	values = maps.Clone(values)
	for k, v := range values {
		// It takes no empty list.
		if l, ok := v.([]string); ok && len(l) == 0 {
			delete(values, k)
			if err := o.call(ctx, "uci", "delete", map[string]any{"config": file, "section": name, "option": k}, nil); err != nil && !ubusRefused(err, 4) {
				return err
			}
		}
	}
	if len(values) == 0 {
		return nil
	}
	return o.call(ctx, "uci", "set", map[string]any{"config": file, "section": name, "values": values}, nil)
}

// apply puts the changes into force. The device undoes them by itself if this
// firewall can't reach it afterwards.
func (o *openwrt) apply(ctx context.Context, change func() error) error {
	err := change()
	if err == nil {
		err = o.call(ctx, "uci", "apply", map[string]any{"rollback": true, "timeout": 30}, nil)
	}
	if err != nil {
		// Nothing half done may stay for the next change.
		for _, file := range []string{"network", "wireless", "dhcp", "system"} {
			_ = o.call(context.WithoutCancel(ctx), "uci", "revert", map[string]any{"config": file}, nil)
		}
		return err
	}
	for try := 0; ; try++ {
		if !pause(ctx) {
			return errors.New("no answer after the change, so the device undoes it")
		}
		err = o.call(ctx, "uci", "confirm", nil, nil)
		// Without data there is nothing left to confirm.
		if err == nil || ubusRefused(err, 5) {
			return nil
		}
		if try > 8 {
			return fmt.Errorf("the device undoes the change, because it was not confirmed: %w", err)
		}
	}
}

// wrt is how the bridge of the device is set up.
type wrt struct {
	bridge section
	vlans  []section // of that bridge
	ifaces []section
	devs   []section
	hosts  []row  // mac-address, port and local
	uplink string // the port to the firewall
}

// member splits an entry such as lan1:u*.
func member(s string) (port string, tagged, pvid bool) {
	port, flags, _ := strings.Cut(s, ":")
	return port, strings.Contains(flags, "t"), flags == "" || strings.Contains(flags, "*") || flags == "u"
}

func (o *openwrt) read(ctx context.Context, macs []string) (w wrt, err error) {
	all, err := o.sections(ctx, "network")
	if err != nil {
		return w, err
	}
	for _, s := range all {
		if s.kind() == "device" {
			w.devs = append(w.devs, s)
		}
		switch {
		case s.kind() == "device" && s.text("type") == "bridge" && (w.bridge == nil || s.text("name") == "br-lan"):
			w.bridge = s
		case s.kind() == "interface" && s.name() != "loopback":
			w.ifaces = append(w.ifaces, s)
		}
	}
	if w.bridge == nil {
		return w, nil
	}
	name := w.bridge.text("name")
	for _, s := range all {
		if s.kind() == "bridge-vlan" && s.text("device") == name {
			w.vlans = append(w.vlans, s)
		}
	}
	if w.hosts, err = o.hosts(ctx, name); err != nil {
		return w, err
	}
	for _, h := range w.hosts {
		if h["local"] != "yes" && slices.Contains(macs, h["mac-address"]) {
			w.uplink = h["port"]
		}
	}
	return w, nil
}

// bridgePortRE finds lines such as "lan1 (1)".
var bridgePortRE = regexp.MustCompile(`(?m)^(\S+) \((\d+)\)\s*$`)

var bridgeNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// hosts asks the bridge at which port it saw each device.
func (o *openwrt) hosts(ctx context.Context, bridge string) ([]row, error) {
	if !bridgeNameRE.MatchString(bridge) {
		return nil, nil
	}
	show := func(what string) (string, error) {
		var out struct {
			Out string `json:"stdout"`
		}
		err := o.call(ctx, "file", "exec", map[string]any{"command": "/usr/sbin/brctl", "params": []string{what, bridge}}, &out)
		if ubusRefused(err, 3, 4, 6) {
			return "", nil // the rights of this user are limited, so ports stay unknown
		}
		return out.Out, err
	}
	macs, err := show("showmacs")
	if err != nil {
		return nil, err
	}
	ports, err := show("showstp")
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, m := range bridgePortRE.FindAllStringSubmatch(ports, -1) {
		names[m[2]] = m[1]
	}
	var out []row
	for _, l := range strings.Split(macs, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && mac(f[1]) != "" {
			out = append(out, row{"mac-address": mac(f[1]), "port": names[f[0]], "local": f[2]})
		}
	}
	return out, nil
}

// vlan finds the entry of a VLAN of the bridge.
func (w wrt) vlan(n int) section {
	for _, s := range w.vlans {
		if s.text("vlan") == strconv.Itoa(n) {
			return s
		}
	}
	return nil
}

// number turns what the switch uses into what the firewall sees. VLAN 1 is the
// network without a number, as usual.
func (w wrt) number(s string) int {
	n, _ := strconv.Atoi(s)
	if n == 1 {
		return 0
	}
	return n
}

// ofInterface tells the VLAN of an interface, such as one with br-lan.30.
func (w wrt) ofInterface(name string) (int, bool) {
	for _, i := range w.ifaces {
		if i.name() != name {
			continue
		}
		dev, n, tagged := strings.Cut(i.text("device"), ".")
		if w.bridge == nil || dev != w.bridge.text("name") {
			return 0, false
		}
		if !tagged {
			return 0, true
		}
		return w.number(n), true
	}
	return 0, false
}

func (o *openwrt) Facts(ctx context.Context) (Facts, error) {
	f := Facts{Product: "OpenWrt"}
	var board struct {
		Hostname, Model string
		Release         struct{ Version string }
	}
	if err := o.call(ctx, "system", "board", nil, &board); err != nil {
		return f, err
	}
	f.Version = board.Release.Version
	var links map[string]struct {
		MAC     string `json:"macaddr"`
		Carrier bool   `json:"carrier"`
	}
	if err := o.call(ctx, "network.device", "status", nil, &links); err != nil {
		return f, err
	}
	w, err := o.read(ctx, nil)
	if err != nil {
		return f, err
	}
	air, err := o.sections(ctx, "wireless")
	if err != nil {
		return f, err
	}
	e := Equipment{Name: or(board.Hostname, "OpenWrt"), Model: board.Model, Version: f.Version, Kind: api.ControllerEquipmentKindSwitch, Up: true}
	e.CanRestart = true
	f.Networks = []Network{{Name: "untagged"}}
	var members []string
	if w.bridge != nil {
		e.MAC, members = mac(links[w.bridge.text("name")].MAC), w.bridge.list("ports")
	}
	ports := map[string]*Port{}
	for _, name := range members {
		ports[name] = &Port{ID: name, Up: links[name].Carrier, CanSwitch: true, Enabled: !w.device(name).off("enabled")}
		if e.MAC == "" {
			e.MAC = mac(links[name].MAC)
		}
	}
	// A router may have no bridge at all.
	for _, name := range slices.Sorted(maps.Keys(links)) {
		if a := mac(links[name].MAC); e.MAC == "" && a != "00:00:00:00:00:00" {
			e.MAC = a
		}
	}
	for _, s := range w.vlans {
		n := w.number(s.text("vlan"))
		if n > 0 {
			label := "vlan" + s.text("vlan")
			for _, i := range w.ifaces {
				if v, ok := w.ofInterface(i.name()); ok && v == n {
					label = i.name()
				}
			}
			f.Networks = append(f.Networks, Network{ID: s.name(), Name: label, VLAN: n})
		}
		for _, x := range s.list("ports") {
			name, tagged, pvid := member(x)
			p := ports[name]
			if p == nil {
				continue
			}
			if tagged {
				p.Uplink = true
			} else if pvid {
				p.VLAN = n
			}
		}
	}
	for _, name := range members {
		e.Ports = append(e.Ports, *ports[name])
	}
	if f.Interfaces, err = o.interfaces(ctx, w, e.MAC); err != nil {
		return f, err
	}
	radioOff := map[string]bool{}
	for _, s := range air {
		if s.kind() == "wifi-device" {
			radioOff[s.name()] = s.on("disabled")
		}
	}
	for _, s := range air {
		if s.kind() != "wifi-iface" {
			continue
		}
		on, name := !s.on("disabled") && !radioOff[s.text("device")], or(s.text("ssid"), s.name())
		if s.text("mode") == "ap" {
			e.Kind = api.ControllerEquipmentKindAccessPoint
			if v, ok := w.ofInterface(s.text("network")); ok {
				f.Wifi = append(f.Wifi, Wifi{ID: s.name(), Name: name, VLAN: v, Enabled: on})
				continue
			}
		}
		f.Interfaces = append(f.Interfaces, Interface{ID: "wifi/" + s.name(), Name: name, Kind: api.ControllerInterfaceKindWifi, Equipment: e.MAC, Enabled: on})
	}
	// These know the wireless devices.
	var air2 map[string]struct {
		Interfaces []struct {
			Section string `json:"section"`
			Name    string `json:"ifname"`
		} `json:"interfaces"`
	}
	if err := o.call(ctx, "network.wireless", "status", nil, &air2); err != nil && !ubusRefused(err, 3, 4, 6) {
		return f, err
	}
	ssid := map[string]string{}
	for _, radio := range air2 {
		for _, i := range radio.Interfaces {
			for _, s := range air {
				if s.name() == i.Section {
					ssid[i.Name] = or(s.text("ssid"), i.Name)
				}
			}
		}
	}
	var hints map[string]struct {
		Name  string   `json:"name"`
		Addrs []string `json:"ipaddrs"`
	}
	if err := o.call(ctx, "luci-rpc", "getHostHints", nil, &hints); err != nil && !ubusRefused(err, 3, 4, 6) {
		return f, err
	}
	about := map[string]Client{}
	for m, h := range hints {
		c := Client{Name: h.Name}
		if len(h.Addrs) > 0 {
			c.Address = h.Addrs[0]
		}
		about[mac(m)] = c
	}
	blocked := map[string]bool{}
	for _, s := range air {
		if s.text("macfilter") == "deny" {
			for _, m := range s.list("maclist") {
				blocked[mac(m)] = true
			}
		}
	}
	seen := map[string]bool{}
	for _, h := range w.hosts {
		a := h["mac-address"]
		if h["local"] == "yes" || seen[a] {
			continue
		}
		seen[a] = true
		c := about[a]
		c.MAC, c.Equipment, c.Blocked = a, e.MAC, blocked[a]
		if n := ssid[h["port"]]; n != "" {
			c.Wifi = n
		} else {
			c.Port = h["port"]
		}
		f.Clients = append(f.Clients, c)
	}
	f.Equipment = []Equipment{e}
	return f, nil
}

// posixZone is what a small system needs to know about a time zone. The last
// line of the file of the zone has it.
func posixZone(name string) string {
	if strings.Contains(name, "..") {
		return ""
	}
	b, err := os.ReadFile(filepath.Join("/usr/share/zoneinfo", name))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	return lines[len(lines)-1]
}

func (o *openwrt) Check(ctx context.Context, f Facts, want Want) ([]Finding, error) {
	w, err := o.read(ctx, want.MACs)
	if err != nil {
		return nil, err
	}
	var out []Finding
	numbered := slices.ContainsFunc(want.Networks, func(n Wanted) bool { return n.VLAN > 0 })
	switch {
	case w.bridge == nil:
		out = append(out, Finding{ID: "bridge", Title: "No bridge", Now: "Its ports are not joined", Wanted: "A bridge with its ports, as OpenWrt has it from the start",
			Why: "Without it, this firewall can't give its ports and Wi-Fi networks a VLAN"})
	case numbered && len(w.vlans) == 0:
		out = append(out, Finding{ID: "vlan-filtering", Title: "VLANs are not kept apart on " + w.bridge.text("name"), Now: "VLAN filtering is off",
			Wanted: "On, under Network, Interfaces, Devices, Bridge VLAN filtering. Give VLAN 1 to all ports as untagged, and choose the device " + w.bridge.text("name") + ".1 for the interface lan. The device undoes it when you lose the connection",
			Why:    "As long as it is off, no VLAN can be created here"})
	default:
		out = missing(o, f, want)
	}

	file, err := o.sections(ctx, "system")
	if err != nil {
		return nil, err
	}
	for _, s := range file {
		change := func(values map[string]any) func(context.Context) error {
			return func(ctx context.Context) error {
				return o.apply(ctx, func() error { return o.set(ctx, "system", s.name(), values) })
			}
		}
		if s.kind() == "system" && want.Timezone != "" && s.text("zonename") != want.Timezone {
			if zone := posixZone(want.Timezone); zone != "" {
				out = append(out, Finding{ID: "timezone", Title: "Time zone", Now: or(s.text("zonename"), "Not set"), Wanted: want.Timezone,
					Why: "Times in its log then match those of the firewall", Fix: change(map[string]any{"zonename": want.Timezone, "timezone": zone})})
			}
		}
		if s.kind() == "timeserver" && want.Time != "" {
			now := s.list("server")
			off := s.text("enabled") == "0"
			if off || !slices.Equal(now, []string{want.Time}) {
				shown := or(strings.Join(now, ", "), "None")
				if off {
					shown = "Off"
				}
				out = append(out, Finding{ID: "time", Title: "Time server", Now: shown, Wanted: want.Time,
					Why: "Both then have the same time, also without the internet", Fix: change(map[string]any{"enabled": "1", "server": []string{want.Time}})})
			}
		}
	}

	leases, err := o.sections(ctx, "dhcp")
	if err != nil {
		return nil, err
	}
	for _, s := range leases {
		vlan, here := w.ofInterface(s.text("interface"))
		if s.kind() != "dhcp" || !here || s.on("ignore") || s.text("dhcpv4") == "disabled" || !slices.ContainsFunc(want.Networks, func(n Wanted) bool { return n.VLAN == vlan && n.DHCP }) {
			continue
		}
		out = append(out, Finding{ID: "dhcp-" + s.name(), Title: "Second DHCP server on " + s.text("interface"), Now: "The device gives out addresses", Wanted: "Only this firewall does",
			Why:  "Devices that get their address from it may go around this firewall, and the firewall does not know them",
			Risk: "Devices get other addresses", Careful: true,
			Fix: func(ctx context.Context) error {
				return o.apply(ctx, func() error { return o.set(ctx, "dhcp", s.name(), map[string]any{"ignore": "1"}) })
			}})
	}
	for _, i := range w.ifaces {
		vlan, here := w.ofInterface(i.name())
		if !here || i.text("proto") != "static" || len(i.list("ipaddr")) == 0 {
			continue
		}
		k := slices.IndexFunc(want.Networks, func(n Wanted) bool { return n.VLAN == vlan && n.Address.IsValid() })
		if k < 0 || want.DNS == "" || want.Networks[k].Address.Addr().String() != want.DNS {
			continue // not the network that the firewall reaches it in
		}
		if now := i.list("dns"); !slices.Equal(now, []string{want.DNS}) {
			out = append(out, Finding{ID: "dns", Title: "DNS server", Now: or(strings.Join(now, ", "), "None"), Wanted: want.DNS,
				Why: "It then finds updates and names of your own network through this firewall",
				Fix: func(ctx context.Context) error {
					return o.apply(ctx, func() error { return o.set(ctx, "network", i.name(), map[string]any{"dns": []string{want.DNS}}) })
				}})
		}
	}

	var may struct{ Access bool }
	if err := o.call(ctx, "session", "access", map[string]any{"scope": "ubus", "object": "system", "function": "reboot"}, &may); err != nil && !ubusRefused(err, 6) {
		return nil, err
	} else if !may.Access {
		out = append(out, Finding{ID: "rights", Title: "Rights of the user", Now: "It may not restart the device or see whether its interfaces are connected", Wanted: "The file kuvryn-guard.json from the documentation of this version of the firewall. Put it there again, and restart rpcd",
			Why: "Older versions of the file do not have these rights"})
	}

	var services map[string]struct{ Enabled, Running bool }
	if err := o.call(ctx, "rc", "list", nil, &services); err != nil && !ubusRefused(err, 3, 4, 6) {
		return nil, err
	}
	const seen = "The firewall then sees at which port the device is, and the map shows it"
	if l, ok := services["lldpd"]; !ok {
		out = append(out, Finding{ID: "lldp", Title: "LLDP", Now: "Not installed", Wanted: "Install the package lldpd, under System, Software", Why: seen})
	} else if !l.Enabled || !l.Running {
		out = append(out, Finding{ID: "lldp", Title: "LLDP", Now: "Off", Wanted: "On", Why: seen, Fix: func(ctx context.Context) error {
			for _, action := range []string{"enable", "start"} {
				if err := o.call(ctx, "rc", "init", map[string]any{"name": "lldpd", "action": action}, nil); err != nil {
					return err
				}
			}
			return nil
		}})
	}
	return out, nil
}

var notInName = regexp.MustCompile(`[^a-z0-9]+`)

// AddNetwork also makes an interface, because a Wi-Fi network needs one.
func (o *openwrt) AddNetwork(ctx context.Context, _ Facts, want Want, n Wanted) error {
	w, err := o.read(ctx, want.MACs)
	switch {
	case err != nil:
		return err
	case len(w.vlans) == 0:
		return errors.New("VLAN filtering is off on the device. Turn it on there first")
	case w.uplink == "":
		return errors.New("the device does not see this firewall at any port, so it is not clear which port has to carry the VLAN")
	}
	ports := []string{w.uplink + ":t"}
	for _, s := range w.vlans {
		for _, x := range s.list("ports") {
			if port, tagged, _ := member(x); tagged && !slices.Contains(ports, port+":t") {
				ports = append(ports, port+":t")
			}
		}
	}
	bridge, number := w.bridge.text("name"), strconv.Itoa(n.VLAN)
	name := strings.Trim(notInName.ReplaceAllString(strings.ToLower(n.Name), "_"), "_")
	if name == "" || len(name) > 12 || slices.ContainsFunc(w.ifaces, func(i section) bool { return i.name() == name }) {
		name = "vlan" + number
	}
	return o.apply(ctx, func() error {
		if err := o.call(ctx, "uci", "add", map[string]any{"config": "network", "type": "bridge-vlan", "values": map[string]any{"device": bridge, "vlan": number, "ports": ports}}, nil); err != nil {
			return err
		}
		return o.call(ctx, "uci", "add", map[string]any{"config": "network", "type": "interface", "name": name, "values": map[string]any{"device": bridge + "." + number, "proto": "none"}}, nil)
	})
}

func (o *openwrt) SetPort(ctx context.Context, f Facts, _, port string, vlan int) error {
	w, err := o.read(ctx, nil)
	if err != nil {
		return err
	}
	if len(w.vlans) == 0 {
		return errors.New("VLAN filtering is off on the device. Turn it on there first")
	}
	to := w.vlan(max(vlan, 1))
	if to == nil {
		return fmt.Errorf("the device does not know %s", vlanName(vlan))
	}
	return o.apply(ctx, func() error {
		for _, s := range w.vlans {
			var now, next []string
			now = s.list("ports")
			for _, x := range now {
				if p, tagged, _ := member(x); p != port || tagged {
					next = append(next, x)
				}
			}
			if s.name() == to.name() {
				next = append(next, port+":u*")
			}
			if slices.Equal(now, next) {
				continue
			}
			if err := o.set(ctx, "network", s.name(), map[string]any{"ports": next}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (o *openwrt) SetWifi(ctx context.Context, _ Facts, id string, vlan int) error {
	w, err := o.read(ctx, nil)
	if err != nil {
		return err
	}
	for _, i := range w.ifaces {
		if v, ok := w.ofInterface(i.name()); ok && v == vlan {
			return o.apply(ctx, func() error { return o.set(ctx, "wireless", id, map[string]any{"network": i.name()}) })
		}
	}
	return fmt.Errorf("the device has no interface for %s", vlanName(vlan))
}

// Block keeps a device off the Wi-Fi. OpenWrt has no such list for its ports.
func (o *openwrt) Block(ctx context.Context, addr string, on bool) error {
	air, err := o.sections(ctx, "wireless")
	if err != nil {
		return err
	}
	changes := map[string]map[string]any{}
	for _, s := range air {
		filter, list := s.text("macfilter"), s.list("maclist")
		at := slices.IndexFunc(list, func(m string) bool { return mac(m) == mac(addr) })
		switch {
		case s.kind() != "wifi-iface" || s.text("mode") != "ap" || filter == "allow":
			// A list of those who may come in is somebody's own choice.
		case on && at < 0:
			if filter != "deny" {
				list = nil // it was not in use
			}
			changes[s.name()] = map[string]any{"macfilter": "deny", "maclist": append(list, mac(addr))}
		case !on && filter == "deny" && at >= 0:
			list = slices.Delete(list, at, at+1)
			if len(list) == 0 {
				changes[s.name()] = map[string]any{"macfilter": "disable", "maclist": []string{}}
			} else {
				changes[s.name()] = map[string]any{"maclist": list}
			}
		}
	}
	if len(changes) == 0 {
		return nil
	}
	return o.apply(ctx, func() error {
		for name, values := range changes {
			if err := o.set(ctx, "wireless", name, values); err != nil {
				return err
			}
		}
		return nil
	})
}

// device finds the settings of a port, if it has any.
func (w wrt) device(name string) section {
	for _, s := range w.devs {
		if s.text("name") == name && s.text("type") == "" {
			return s
		}
	}
	return nil
}

// kindOfWrt sorts the interfaces by their protocol.
func kindOfWrt(s section) api.ControllerInterfaceKind {
	switch s.text("proto") {
	case "qmi", "mbim", "ncm", "3g", "directip", "modemmanager", "wwan", "qmap", "quectel", "fibocom", "xmm", "atc", "rmnet":
		return api.ControllerInterfaceKindMobile
	case "wireguard", "amneziawg", "openvpn", "openconnect", "l2tp", "pptp", "sstp", "vti", "vxlan", "gre", "gretap", "ipip", "xfrm", "tailscale", "zerotier":
		return api.ControllerInterfaceKindVpn
	}
	for _, p := range []string{"wwan", "rmnet", "usb", "ppp", "rndis"} {
		if strings.HasPrefix(s.text("device"), p) {
			return api.ControllerInterfaceKindMobile
		}
	}
	return api.ControllerInterfaceKindNetwork
}

// interfaces lists those of the device, such as lan and wwan.
func (o *openwrt) interfaces(ctx context.Context, w wrt, own string) ([]Interface, error) {
	var now struct {
		All []struct {
			Name string `json:"interface"`
			Up   bool   `json:"up"`
			IPv4 []struct {
				Address string `json:"address"`
			} `json:"ipv4-address"`
			IPv6 []struct {
				Address string `json:"address"`
			} `json:"ipv6-address"`
		} `json:"interface"`
	}
	err := o.call(ctx, "network.interface", "dump", nil, &now)
	known := err == nil
	if err != nil && !ubusRefused(err, 3, 4, 6) {
		return nil, err
	}
	up, here := map[string]bool{}, map[string]bool{}
	at := o.addresses(ctx)
	for _, i := range now.All {
		up[i.Name] = i.Up
		for _, a := range append(i.IPv4, i.IPv6...) {
			here[i.Name] = here[i.Name] || slices.Contains(at, a.Address)
		}
	}
	var out []Interface
	for _, s := range w.ifaces {
		x := Interface{ID: s.name(), Name: s.name(), Kind: kindOfWrt(s), Equipment: own, Enabled: !s.on("disabled")}
		if known {
			x.Up = model.Ptr(up[s.name()])
		}
		if here[s.name()] || !known && slices.ContainsFunc(s.list("ipaddr"), func(a string) bool {
			a, _, _ = strings.Cut(a, "/")
			return slices.Contains(at, a)
		}) {
			x.Locked = lockedAddress
		}
		out = append(out, x)
	}
	return out, nil
}

func (o *openwrt) Switch(ctx context.Context, f Facts, i Interface, on bool) error {
	flag := map[bool]string{true: "1", false: "0"}
	if name, ok := strings.CutPrefix(i.ID, "wifi/"); ok {
		return o.switchWifi(ctx, name, on)
	}
	if i.Port != "" {
		w, err := o.read(ctx, nil)
		if err != nil {
			return err
		}
		return o.apply(ctx, func() error {
			values := map[string]any{"enabled": flag[on]}
			if s := w.device(i.Port); s != nil {
				return o.set(ctx, "network", s.name(), values)
			}
			values["name"] = i.Port
			return o.call(ctx, "uci", "add", map[string]any{"config": "network", "type": "device", "values": values}, nil)
		})
	}
	w, err := o.read(ctx, nil)
	if err != nil {
		return err
	}
	if err := o.apply(ctx, func() error { return o.set(ctx, "network", i.ID, map[string]any{"disabled": flag[!on]}) }); err != nil || !on {
		return err
	}
	for _, s := range w.ifaces {
		// Such an interface waits for somebody to start it.
		if s.name() == i.ID && s.off("auto") {
			err := o.call(ctx, "network.interface", "up", map[string]any{"interface": i.ID}, nil)
			if ubusRefused(err, 6) {
				return errWrtRights
			}
			return err
		}
	}
	return nil
}

// switchWifi also turns the radio on where that is off. The other networks of
// that radio then stay off.
func (o *openwrt) switchWifi(ctx context.Context, name string, on bool) error {
	air, err := o.sections(ctx, "wireless")
	if err != nil {
		return err
	}
	at := slices.IndexFunc(air, func(s section) bool { return s.kind() == "wifi-iface" && s.name() == name })
	if at < 0 {
		return fmt.Errorf("there is no Wi-Fi network %q", name)
	}
	radio := air[at].text("device")
	wake := on && slices.ContainsFunc(air, func(s section) bool {
		return s.kind() == "wifi-device" && s.name() == radio && s.on("disabled")
	})
	return o.apply(ctx, func() error {
		if wake {
			for _, s := range air {
				if s.kind() == "wifi-iface" && s.text("device") == radio && s.name() != name {
					if err := o.set(ctx, "wireless", s.name(), map[string]any{"disabled": "1"}); err != nil {
						return err
					}
				}
			}
			if err := o.set(ctx, "wireless", radio, map[string]any{"disabled": "0"}); err != nil {
				return err
			}
		}
		return o.set(ctx, "wireless", name, map[string]any{"disabled": map[bool]string{true: "0", false: "1"}[on]})
	})
}

var errWrtRights = errors.New("the user may not do this on the device. Put the file kuvryn-guard.json from the documentation of this firewall there again, because older versions of it lack this right")

func (o *openwrt) Restart(ctx context.Context, _ Equipment) error {
	err := restarting(o.call(ctx, "system", "reboot", nil, nil))
	if ubusRefused(err, 6) {
		return errWrtRights
	}
	return err
}
