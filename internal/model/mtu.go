package model

import "github.com/azrtydxb/Kuvryn-Guard/internal/api"

const (
	// PppoeMTU is the largest packet over PPPoE on a cable with normal packets.
	PppoeMTU = 1492
	// pppoeHeader is what PPPoE adds to each packet.
	pppoeHeader = 8
	normalMTU   = 1500
)

// MTUs returns the size of packets for the interfaces where a setting decides about
// it. What carries an interface gets room for its packets: the port of a VLAN or of
// PPPoE, and the members of a bridge or bond. Without that, large packets would
// vanish there, and nobody would see why.
func MTUs(c Config) map[string]int {
	out := map[string]int{}
	for _, i := range c.Interfaces {
		if i.Mtu != nil {
			out[i.Name] = *i.Mtu
		}
	}
	raise := func(name string, mtu int) bool {
		i, ok := FindInterface(c, name)
		if !ok || !carriesLarge(i.Type) || mtu <= max(out[name], normalMTU) {
			return false
		}
		out[name] = mtu
		return true
	}
	for changed := true; changed; {
		changed = false
		for _, i := range c.Interfaces {
			mtu, ok := out[i.Name]
			if !ok {
				continue
			}
			switch i.Type {
			case api.InterfaceTypeVlan:
				changed = raise(Str(i.Parent), mtu) || changed
			case api.InterfaceTypePppoe:
				changed = raise(Str(i.Parent), min(mtu, normalMTU)+pppoeHeader) || changed
			case api.InterfaceTypeBridge, api.InterfaceTypeBond:
				for _, m := range List(i.Members) {
					changed = raise(m, mtu) || changed
				}
			}
		}
	}
	// A VLAN is like its parent, but not when that only grew for somebody else. Linux
	// would take what the parent has at the moment when it makes the VLAN.
	for range c.Interfaces { // a VLAN can be on a VLAN
		for _, i := range c.Interfaces {
			if _, ok := out[i.Name]; ok || i.Type != api.InterfaceTypeVlan {
				continue
			}
			if p, ok := FindInterface(c, Str(i.Parent)); ok && out[p.Name] > 0 {
				out[i.Name] = normalMTU
				if p.Mtu != nil {
					out[i.Name] = *p.Mtu
				} else if p.Type == api.InterfaceTypeVlan {
					out[i.Name] = out[p.Name]
				}
			}
		}
	}
	return out
}

// carriesLarge says whether the packets of t can grow with what is on top of it. Those
// of tunnels depend on the way they take.
func carriesLarge(t api.InterfaceType) bool {
	switch t {
	case api.InterfaceTypeEthernet, api.InterfaceTypeVlan, api.InterfaceTypeBridge, api.InterfaceTypeBond:
		return true
	}
	return false
}
