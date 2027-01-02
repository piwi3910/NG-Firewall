package model

import (
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

func httpURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

func within(v *checker, path []string, n *int, from, to int) {
	if n != nil && (*n < from || *n > to) {
		v.add(path, "Use a number from %d to %d", from, to)
	}
}

// monitoring checks monitors, actions, schedules and the routes that use them.
func (v *checker) monitoring() {
	ifaces := map[string]api.Interface{}
	for _, i := range v.c.Interfaces {
		ifaces[i.Name] = i
	}
	addrs := map[string]api.Address{}
	for _, a := range v.c.Addresses {
		addrs[a.Name] = a
	}
	linked := map[string]api.Controller{}
	for _, x := range List(v.c.Controllers) {
		linked[x.Name] = x
	}
	monitors := keys(v, "monitors", List(v.c.Monitors), func(m api.Monitor) string { return m.Name }, nameRE, nameRule)
	actions := keys(v, "actions", List(v.c.Actions), func(a api.Action) string { return a.Name }, nameRE, nameRule)
	keys(v, "schedules", List(v.c.Schedules), func(s api.Schedule) string { return s.Name }, nameRE, nameRule)

	for _, m := range List(v.c.Monitors) {
		p := func(f string) []string { return at("monitors", m.Name, f) }
		v.test(p, m, ifaces)
		refs(v, actions, "action", List(m.OnDown), p("onDown"))
		refs(v, actions, "action", List(m.OnUp), p("onUp"))
	}

	for _, a := range List(v.c.Actions) {
		p := func(f string) []string { return at("actions", a.Name, f) }
		switch a.Type {
		case api.ActionTypeAlert:
		case api.ActionTypeWebhook:
			if !httpURL(Str(a.Url)) {
				v.add(p("url"), "Give the full address to call, starting with https://")
			}
		case api.ActionTypeReconnect:
			i, ok := ifaces[Str(a.Interface)]
			if !ok {
				v.add(p("interface"), "Choose the interface to reconnect")
			} else if !FromProvider(i) {
				v.add(p("interface"), "%s has neither PPPoE, DHCP nor a modem, so there is nothing to reconnect", i.Name)
			}
		case api.ActionTypeAddAddress, api.ActionTypeRemoveAddress:
			if o, ok := addrs[Str(a.Object)]; !ok || o.Type != api.AddressTypeDynamic {
				v.add(p("object"), "Choose a dynamic address object")
			}
			if _, err := ipset.Parse(Str(a.Address)); err != nil {
				v.add(p("address"), "%q is not a host, network or range", Str(a.Address))
			}
		case api.ActionTypeDeviceInterfaceOn, api.ActionTypeDeviceInterfaceOff, api.ActionTypeDeviceReboot:
			x, ok := linked[Str(a.Controller)]
			reboot := a.Type == api.ActionTypeDeviceReboot
			switch {
			case !ok:
				v.add(p("controller"), "Choose the controller or device")
			case reboot && !CanReboot(x.Type):
				v.add(p("controller"), "The firewall cannot restart %q, because its API does not offer that", x.Name)
			case !reboot && !CanSwitch(x.Type):
				v.add(p("controller"), "The firewall cannot turn interfaces of %q on or off", x.Name)
			}
			if !reboot && Str(a.DeviceInterface) == "" {
				v.add(p("deviceInterface"), "Choose the interface")
			}
			for f, s := range map[string]string{"deviceInterface": Str(a.DeviceInterface), "device": Str(a.Device)} {
				if len(s) > 200 {
					v.add(p(f), "This is not the name or ID of something there")
				}
			}
		case api.ActionTypeTurnOn, api.ActionTypeTurnOff: // see turns, which needs what is off as well
		default:
			v.add(p("type"), "%q is not an action", a.Type)
		}
	}

	for _, s := range List(v.c.Schedules) {
		p := func(f string) []string { return at("schedules", s.Name, f) }
		days(v, p("days"), List(s.Days))
		if Str(s.Time) != "" && s.EveryMinutes != nil {
			v.add(p("time"), "Set either a time or a number of minutes")
		} else if Str(s.Time) == "" && s.EveryMinutes == nil && len(List(s.During)) == 0 {
			v.add(p("time"), "Set a time, a number of minutes or a time range")
		} else if t := Str(s.Time); t != "" {
			v.clock(p("time"), t)
		}
		within(v, p("everyMinutes"), s.EveryMinutes, 1, 1440)
		if len(s.Actions) == 0 {
			v.add(p("actions"), "Choose what to do")
		}
		refs(v, actions, "action", s.Actions, p("actions"))
	}

	for _, t := range RoutingTables(v.c) {
		for _, r := range t.Routes {
			v.backup(t.Vrf, r, monitors)
		}
	}
}

// test checks what a monitor tests. p gives the path of a field.
func (v *checker) test(p func(string) []string, m api.Monitor, ifaces map[string]api.Interface) {
	host := func() bool {
		_, err := netip.ParseAddr(m.Target)
		return err == nil || HostName(m.Target)
	}
	switch m.Type {
	case api.MonitorTypePing, api.MonitorTypeTcp:
		if !host() {
			v.add(p("target"), "%q is not a host name or IP address", m.Target)
		}
		if m.Type == api.MonitorTypeTcp && m.Port == nil {
			v.add(p("port"), "A tcp test needs a port")
		}
	case api.MonitorTypeHttp:
		if !httpURL(m.Target) {
			v.add(p("target"), "Give a full address, such as https://example.com/")
		}
	case api.MonitorTypeUps:
		if !HasUps(v.c) {
			v.add(p("type"), "Set up the UPS first")
		}
		if m.Target != "" || Str(m.Interface) != "" {
			v.add(p("target"), "A ups test has no target and no interface. It is down while the power is out")
		}
	case api.MonitorTypeDns:
		if !HostName(m.Target) {
			v.add(p("target"), "%q is not a name to look up", m.Target)
		}
	default:
		v.add(p("type"), "%q is not a kind of test", m.Type)
	}
	if m.Port != nil && m.Type != api.MonitorTypeTcp {
		v.add(p("port"), "Only a tcp test has a port")
	}
	within(v, p("port"), m.Port, 1, 65535)
	within(v, p("intervalSeconds"), m.IntervalSeconds, 2, 86400)
	within(v, p("failures"), m.Failures, 1, 100)
	if i := Str(m.Interface); i != "" {
		ref(v, ifaces, "interface", i, p("interface"))
		if m.Type == api.MonitorTypeDns {
			v.add(p("interface"), "A dns test uses the DNS settings of the firewall and cannot choose an interface")
		}
	}
}

// backup checks the monitor of a static route.
func (v *checker) backup(vrf string, r api.Route, monitors map[string]api.Monitor) {
	p := func(f string) []string {
		if vrf != "" {
			return at("vrfs", vrf, "routes", r.Destination, f)
		}
		return at("routes", r.Destination, f)
	}
	mon, backup := Str(r.Monitor), Str(r.BackupGateway)
	if (mon == "") != (backup == "") {
		v.add(p("monitor"), "A monitor and a backup gateway only work together")
		return
	}
	if mon == "" {
		return
	}
	ref(v, monitors, "monitor", mon, p("monitor"))
	b, err := netip.ParseAddr(backup)
	gw, gerr := netip.ParseAddr(r.Gateway)
	switch {
	case err != nil || b.Zone() != "" || b.Is4In6():
		v.add(p("backupGateway"), "%q is not an IP address", backup)
	case GatewayInterfaceIn(v.c, vrf, b) == "":
		v.add(p("backupGateway"), "%s is not in the network of an interface with a static address", b)
	case gerr == nil && (b == gw || b.Is4() != gw.Is4()):
		v.add(p("backupGateway"), "Use another gateway of the same kind, IPv4 or IPv6")
	}
}

// days checks names of days.
func days[T ~string](v *checker, path []string, l []T) {
	for _, d := range l {
		if !slices.Contains([]string{"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"}, string(d)) {
			v.add(path, "%q is not a day", d)
		}
	}
}

// clock checks a time of day.
func (v *checker) clock(path []string, t string) {
	if _, err := time.Parse("15:04", t); err != nil || len(t) != 5 {
		v.add(path, "%q is not a time, such as 04:30", t)
	}
}
