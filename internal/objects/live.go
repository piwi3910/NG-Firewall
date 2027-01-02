package objects

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// follows says what an object that depends on other parts of the configuration
// depends on.
func follows(c model.Config, a api.Address) string {
	switch a.Type {
	case api.AddressTypeZone:
		return "zone " + strings.Join(zoneInterfaces(c, a), " ")
	case api.AddressTypeDevice, api.AddressTypeUser:
		s := string(a.Type) + " " + strings.Join(objectMACs(c, a), " ")
		if Recognises(a) {
			s += fmt.Sprint(" that are ", model.List(a.Kinds), model.List(a.Systems))
		}
		return s
	case api.AddressTypeTag:
		s := "tag"
		for _, n := range routeNumbers(c, a) {
			s += fmt.Sprintf(" %d", n)
		}
		return s
	case api.AddressTypeCountry:
		return "country " + strings.Join(countryCodes(a), " ")
	case api.AddressTypeHoneypot:
		return "honeypot " + model.HitTime(a).String()
	}
	return ""
}

func zoneInterfaces(c model.Config, a api.Address) []string {
	var out []string
	for _, z := range c.Zones {
		if slices.Contains(model.List(a.Zones), z.Name) {
			out = append(out, z.Interfaces...)
		}
	}
	return out
}

func routeNumbers(c model.Config, a api.Address) []int64 {
	var out []int64
	for _, n := range model.List(a.Tags) {
		if t, ok := model.Tag(c, n); ok {
			out = append(out, model.RouteNumber(t))
		}
	}
	return out
}

// objectDevices lists the devices of a device object, or those whose users are
// in a user object.
func (m *Manager) objectDevices(c model.Config, a api.Address) []api.Device {
	return slices.DeleteFunc(slices.Clone(c.Devices), func(d api.Device) bool { return !holdsDevice(c, a, d) })
}

func holdsDevice(c model.Config, a api.Address, d api.Device) bool {
	if a.Type == api.AddressTypeDevice {
		return slices.Contains(model.List(a.Devices), d.Name)
	}
	return a.Type == api.AddressTypeUser && model.Str(d.User) != "" && model.IsAnyOf(c, model.List(a.Users), *d.User, nil)
}

func objectMACs(c model.Config, a api.Address) []string {
	var out []string
	for _, d := range c.Devices {
		if holdsDevice(c, a, d) {
			out = append(out, model.MACs(d)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// MACs lists the hardware addresses that belong to an object by itself or as a
// member. Rules match them next to the IP addresses, so a device counts from
// its first packet.
func MACs(c model.Config, name string) []string {
	var out []string
	seen := map[string]bool{}
	var add func(string)
	add = func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		for _, a := range c.Addresses {
			if a.Name != name {
				continue
			}
			out = append(out, objectMACs(c, a)...)
			if a.Type == api.AddressTypeGroup {
				for _, x := range model.List(a.Members) {
					add(x)
				}
			}
		}
	}
	add(name)
	slices.Sort(out)
	return slices.Compact(out)
}

// known returns what the configuration itself says about the contents of an
// object. get resolves other objects.
func (m *Manager) known(c model.Config, a api.Address, get func(name string) []ipset.Range) []ipset.Range {
	var out []ipset.Range
	switch a.Type {
	case api.AddressTypeDevice:
		for _, d := range m.objectDevices(c, a) {
			out = append(out, fixedAddresses(d)...)
		}
	case api.AddressTypeUser:
		if m.Users != nil {
			out = m.Users(c, model.List(a.Users))
		}
	case api.AddressTypeTag:
		for _, t := range model.RoutingTables(c) {
			for _, r := range t.Routes {
				if !slices.Contains(model.List(a.Tags), model.Str(r.Tag)) {
					continue
				}
				if p, err := netip.ParsePrefix(r.Destination); err == nil {
					out = append(out, ipset.FromPrefix(p))
				} else {
					out = append(out, get(r.Destination)...)
				}
			}
		}
	}
	return out
}

// run asks a program on this machine. Tests replace it.
type runner func(ctx context.Context, command ...string) ([]byte, error)

func execute(ctx context.Context, command ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, command[0], command[1:]...).Output()
}

func array[T any](b []byte) ([]T, error) {
	var out []T
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, nil
	}
	return out, json.Unmarshal(b, &out)
}

// behind reads the networks on the interfaces of a zone and those that static
// routes and tunnels reach through them. Networks from routing protocols can be
// a million, and are found with a tag instead.
func (m *Manager) behind(ctx context.Context, interfaces []string) ([]ipset.Range, error) {
	var rs []ipset.Range
	for _, i := range interfaces {
		ps, err := m.addresses(i)
		if err != nil {
			continue // not there now, such as a connection that is down
		}
		for _, p := range ps {
			if !p.Addr().IsLinkLocalUnicast() {
				rs = append(rs, ipset.FromPrefix(p))
			}
		}
	}
	for _, family := range []string{"-4", "-6"} {
		for _, proto := range []string{"static", "201"} { // 201 are the routes of SD-WAN
			b, err := m.run(ctx, "ip", "-N", "-j", family, "route", "show", "table", "all", "proto", proto)
			if err != nil {
				return nil, errors.New("cannot read the routes")
			}
			routes, err := array[struct{ Type, Dst, Dev, Table string }](b)
			if err != nil {
				return nil, fmt.Errorf("cannot read the routes: %w", err)
			}
			for _, r := range routes {
				if r.Dst == "default" || !slices.Contains(interfaces, r.Dev) || r.Type != "" && r.Type != "unicast" {
					continue
				}
				// A route without a length leads to one address.
				if x, err := ipset.Parse(r.Dst); err == nil {
					rs = append(rs, x)
				}
			}
		}
	}
	return ipset.Merge(rs), nil
}

// Behind reads the networks of a zone of the running configuration.
func (m *Manager) Behind(ctx context.Context, zone string) ([]ipset.Range, error) {
	m.mu.Lock()
	c := m.c
	m.mu.Unlock()
	return m.behind(ctx, zoneInterfaces(c, api.Address{Zones: &[]string{zone}}))
}

// uses reads the addresses that hardware addresses have now.
func (m *Manager) uses(ctx context.Context, macs []string) ([]ipset.Range, error) {
	if len(macs) == 0 {
		return nil, nil
	}
	b, err := m.run(ctx, "ip", "-j", "neigh", "show")
	if err != nil {
		return nil, errors.New("cannot read which devices are connected")
	}
	seen, err := array[struct {
		Dst, Lladdr string
		State       []string
	}](b)
	if err != nil {
		return nil, fmt.Errorf("cannot read which devices are connected: %w", err)
	}
	var rs []ipset.Range
	for _, n := range seen {
		mac, err := net.ParseMAC(n.Lladdr)
		ip, err2 := netip.ParseAddr(n.Dst)
		if err != nil || err2 != nil || !slices.Contains(macs, mac.String()) || ip.IsLinkLocalUnicast() || ip.IsMulticast() || slices.Contains(n.State, "FAILED") {
			continue
		}
		rs = append(rs, ipset.Range{From: ip, To: ip})
	}
	return ipset.Merge(rs), nil
}

// tagged reads the routes with a tag that routing protocols found.
func (m *Manager) tagged(ctx context.Context, c model.Config, a api.Address) ([]ipset.Range, error) {
	var rs []ipset.Range
	for _, t := range model.RoutingTables(c) {
		if !t.Dynamic() {
			continue
		}
		vrf := ""
		if t.Vrf != "" {
			vrf = " vrf " + t.Vrf
		}
		for _, n := range routeNumbers(c, a) {
			for _, ip := range []string{"ip", "ipv6"} {
				b, err := m.run(ctx, "vtysh", "-c", fmt.Sprintf("show %s route%s tag %d json", ip, vrf, n))
				if err != nil {
					return nil, errors.New("the routing service does not answer")
				}
				var routes map[string][]struct{ Selected bool }
				if s := strings.TrimSpace(string(b)); s != "" {
					if err := json.Unmarshal([]byte(s), &routes); err != nil {
						return nil, fmt.Errorf("cannot read the tagged routes: %w", err)
					}
				}
				for dst, ways := range routes {
					// A route that lost to another one is not in force.
					if !slices.ContainsFunc(ways, func(w struct{ Selected bool }) bool { return w.Selected }) {
						continue
					}
					if p, err := netip.ParsePrefix(dst); err == nil && p.Bits() > 0 {
						rs = append(rs, ipset.FromPrefix(p))
					}
				}
			}
		}
	}
	return ipset.Merge(rs), nil
}
