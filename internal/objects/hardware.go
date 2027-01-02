package objects

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Found is a device that the firewall recognised by itself.
type Found struct {
	MAC    string
	Kind   api.DeviceKind
	System api.DeviceSystem
}

// Recognises reports whether a device object holds devices by what they are,
// and not only by their names.
func Recognises(a api.Address) bool {
	return a.Type == api.AddressTypeDevice && len(model.List(a.Kinds))+len(model.List(a.Systems)) > 0
}

// Fits reports whether a device object takes every device of a kind and system.
// What is not known fits nothing that asks for it.
func Fits(a api.Address, kind api.DeviceKind, system api.DeviceSystem) bool {
	kinds, systems := model.List(a.Kinds), model.List(a.Systems)
	return Recognises(a) && (len(kinds) == 0 || slices.Contains(kinds, kind)) && (len(systems) == 0 || slices.Contains(systems, system))
}

// As returns what a device counts as: what the configuration says, or else what
// was found out.
func As(d api.Device, f Found) (api.DeviceKind, api.DeviceSystem) {
	if d.Kind != nil {
		f.Kind = cmp.Or(*d.Kind, f.Kind)
	}
	if d.System != nil {
		f.System = cmp.Or(*d.System, f.System)
	}
	return f.Kind, f.System
}

// recognised lists the hardware addresses of the devices that fit an object,
// and the addresses of those that have a fixed one in the configuration.
func recognised(c model.Config, a api.Address, found []Found) (macs []string, fixed []ipset.Range) {
	if !Recognises(a) {
		return nil, nil
	}
	seen := map[string]Found{}
	for _, f := range found {
		seen[f.MAC] = f
	}
	named := map[string]bool{}
	for _, d := range c.Devices {
		own := model.MACs(d)
		fits := len(own) == 0 && fitsAs(a, d, Found{})
		for _, mac := range own {
			named[mac] = true
			if fitsAs(a, d, seen[mac]) {
				macs, fits = append(macs, mac), true
			}
		}
		if fits {
			fixed = append(fixed, fixedAddresses(d)...)
		}
	}
	for _, f := range found {
		if !named[f.MAC] && Fits(a, f.Kind, f.System) {
			macs = append(macs, f.MAC)
		}
	}
	slices.Sort(macs)
	return slices.Compact(macs), fixed
}

func fitsAs(a api.Address, d api.Device, f Found) bool {
	kind, system := As(d, f)
	return Fits(a, kind, system)
}

func fixedAddresses(d api.Device) []ipset.Range {
	var out []ipset.Range
	for _, s := range model.List(d.Addresses) {
		if r, err := ipset.Parse(s); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// hardwareOf is the key under which the contents hold the hardware addresses of
// an object that recognises devices. They stand in as IPv6 addresses. No object
// can have such a name.
func hardwareOf(object string) string { return "hardware of " + object }

func fromMACs(macs []string) []ipset.Range {
	var out []ipset.Range
	for _, m := range macs {
		if hw, err := net.ParseMAC(m); err == nil && len(hw) == 6 {
			var b [16]byte
			b[0] = 0xfe
			copy(b[10:], hw)
			a := netip.AddrFrom16(b)
			out = append(out, ipset.Range{From: a, To: a})
		}
	}
	return ipset.Merge(out)
}

// MACs lists the hardware addresses that belong to an object now, by name and
// by what the devices are.
func (l Contents) MACs(c model.Config, name string) []string {
	out := MACs(c, name)
	for _, r := range l[hardwareOf(name)] {
		for a := r.From; a.Compare(r.To) <= 0; a = a.Next() {
			b := a.As16()
			out = append(out, net.HardwareAddr(b[10:]).String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// HardwareChanges reports whether the hardware addresses of an object can change
// without a commit, by itself or through a member.
func HardwareChanges(c model.Config, name string) bool {
	return has(c, name, Recognises)
}

// has looks for an object among the one with a name and its members.
func has(c model.Config, name string, is func(api.Address) bool) bool {
	seen := map[string]bool{}
	var look func(string) bool
	look = func(name string) bool {
		if seen[name] {
			return false
		}
		seen[name] = true
		return slices.ContainsFunc(c.Addresses, func(a api.Address) bool {
			return a.Name == name && (is(a) || a.Type == api.AddressTypeGroup && slices.ContainsFunc(model.List(a.Members), look))
		})
	}
	return look(name)
}

// Live reports whether something else than a person fills an object.
func Live(c model.Config, name string) bool {
	return has(c, name, func(a api.Address) bool { return a.Type != api.AddressTypeStatic && a.Type != api.AddressTypeGroup })
}

// origin says where the contents of an object come from.
func origin(c model.Config, a api.Address, by string) string {
	list := func(l *[]string) string { return strings.Join(model.List(l), ", ") }
	switch a.Type {
	case api.AddressTypeGroup:
		if Live(c, a.Name) {
			return "Its members, of which some change by themselves: " + list(a.Members)
		}
		return "Its members: " + list(a.Members)
	case api.AddressTypeDns:
		return "DNS, by looking up " + list(a.Values)
	case api.AddressTypeFeed:
		if f, ok := ready(a); ok {
			return "The list " + f.Name + " from the web"
		}
		return "The list at " + model.Str(a.Url)
	case api.AddressTypeInterface:
		return "The networks of " + list(a.Interfaces)
	case api.AddressTypeZone:
		return "The networks behind " + list(a.Zones)
	case api.AddressTypeUser:
		return "Devices, sign-ins and VPN connections of " + list(a.Users)
	case api.AddressTypeTag:
		return "Routes with the tag " + list(a.Tags)
	case api.AddressTypeCountry:
		return "The list of networks by country of DB-IP"
	case api.AddressTypeHoneypot:
		return fmt.Sprintf("Senders that connected to the honeypot in the last %d hours", int(model.HitTime(a).Hours()))
	case api.AddressTypeDevice:
		if Recognises(a) {
			return "Device detection, which recognises them on the network"
		}
		return "Where the devices are now: " + list(a.Devices)
	case api.AddressTypeDynamic:
		var from []string
		for _, p := range c.Policies {
			if model.Str(p.AddSourceTo) == a.Name {
				from = append(from, "the policy "+p.Name)
			}
		}
		for _, x := range model.List(c.Actions) {
			if model.Str(x.Object) == a.Name {
				from = append(from, "the action "+x.Name)
			}
		}
		if by != "" {
			from = append(from, by+" through the API")
		}
		if len(from) == 0 {
			return "Programs, through the API. None has filled it yet"
		}
		return "Filled by " + strings.Join(from, ", ")
	}
	for _, s := range model.List(c.Subnets) {
		if s.Name == a.Name {
			return "IPAM, as a subnet"
		}
	}
	for _, x := range model.List(c.Allocations) {
		if x.Name == a.Name {
			return "IPAM, in the subnet " + x.Subnet
		}
	}
	return "Typed in the configuration"
}

// Credit remembers who filled a dynamic object through the API.
func (m *Manager) Credit(name, who string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.objects[name]; l != nil && l.by != who {
		l.by = who
		m.save()
	}
}
