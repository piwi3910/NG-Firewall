package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

func (v *checker) byName(name string) (api.Interface, bool) {
	return FindInterface(v.c, name)
}

// FindInterface returns the interface called name.
func FindInterface(c Config, name string) (api.Interface, bool) {
	i := slices.IndexFunc(c.Interfaces, func(i api.Interface) bool { return i.Name == name })
	if i < 0 {
		return api.Interface{}, false
	}
	return c.Interfaces[i], true
}

func (v *checker) bonds() {
	bondOf := map[string]string{}
	for _, i := range v.c.Interfaces {
		if i.Type != api.InterfaceTypeBond {
			if i.BondMode != nil {
				v.add(at("interfaces", i.Name, "bondMode"), "Only bonds have a bond mode")
			}
			continue
		}
		if len(List(i.Members)) == 0 {
			v.add(at("interfaces", i.Name, "members"), "Add the ports to join")
		}
		if i.BondMode != nil && *i.BondMode != api.InterfaceBondModeLacp && *i.BondMode != api.InterfaceBondModeActiveBackup {
			v.add(at("interfaces", i.Name, "bondMode"), "%q is not a bond mode", *i.BondMode)
		}
		for _, m := range List(i.Members) {
			bondOf[m] = i.Name
		}
	}
	for _, i := range v.c.Interfaces {
		if b := bondOf[Str(i.Parent)]; b != "" {
			v.add(at("interfaces", i.Name, "parent"), "%s is a member of %s. Use %s instead", Str(i.Parent), b, b)
		}
	}
}

// PrefixIDs says which /64 of the provider's prefix each interface uses: the
// one it asks for, else its VLAN number, else the lowest that is free.
func PrefixIDs(c Config) map[string]int {
	type network struct {
		from string
		id   int
	}
	out := map[string]int{}
	used := map[network]bool{}
	take := func(i api.Interface, id int) {
		out[i.Name] = id
		used[network{Str(i.PrefixFrom), id}] = true
	}
	for _, i := range c.Interfaces {
		if Str(i.PrefixFrom) != "" && i.PrefixId != nil {
			take(i, *i.PrefixId)
		}
	}
	for _, vlans := range []bool{true, false} {
		for _, i := range c.Interfaces {
			from := Str(i.PrefixFrom)
			if _, done := out[i.Name]; done || from == "" {
				continue
			}
			id := Int(i.VlanId)
			if fits := id > 0 && id < Networks(c, from) && !used[network{from, id}]; vlans {
				if fits {
					take(i, id)
				}
				continue
			}
			for id = 0; used[network{from, id}]; id++ {
			}
			take(i, id)
		}
	}
	return out
}

// Networks is how many /64 networks fit in the prefix that name asks for.
func Networks(c Config, name string) int {
	i, _ := FindInterface(c, name)
	if n, ok := SixRdLength(i); ok {
		return 1 << min(64-n, 16)
	}
	if n := Int(i.RequestPrefix); n >= 48 && n <= 64 {
		return 1 << (64 - n)
	}
	return 0
}

func (v *checker) prefixes() {
	ids := PrefixIDs(v.c)
	taken := map[string]map[int]string{}
	for _, i := range v.c.Interfaces {
		p := func(f string) []string { return at("interfaces", i.Name, f) }
		if n := i.RequestPrefix; n != nil {
			if *n < 48 || *n > 64 {
				v.add(p("requestPrefix"), "The prefix length must be between 48 and 64")
			}
			if Str(i.PrefixFrom) != "" {
				v.add(p("requestPrefix"), "An interface that has a part of a prefix cannot ask for one itself")
			} else if i.Type != api.InterfaceTypePppoe && (!SetsIPv6(i) && i.Mode == api.InterfaceModeNone || !CarriesEthernet(i.Type)) {
				v.add(p("requestPrefix"), "Only the interface with the address of the internet connection can get a prefix. With PPPoE, that is the PPPoE interface")
			} else if m := IPv6Mode(i); m != api.InterfaceIpv6ModeStatic && !LearnsIPv6(i) {
				v.add(p("requestPrefix"), "Asking for a prefix needs ipv6-mode auto, slaac, dhcpv6 or static")
			}
		}
		from := Str(i.PrefixFrom)
		if from == "" {
			if i.PrefixId != nil {
				v.add(p("prefixId"), "Choose the interface to take the prefix from")
			}
			continue
		}
		up, ok := v.byName(from)
		switch {
		case !ok:
			v.add(p("prefixFrom"), "There is no interface named %q", from)
			continue
		case up.RequestPrefix == nil && up.Type != api.InterfaceTypeN6rd:
			v.add(p("prefixFrom"), "%s does not ask for a prefix. Set the prefix length to request there", from)
			continue
		case !SetsIPv6(i) && i.Mode != api.InterfaceModeStatic:
			v.add(p("prefixFrom"), "Set ipv6-mode to prefix to use a part of the prefix")
		}
		id := ids[i.Name]
		if id < 0 || id >= Networks(v.c, from) {
			v.add(p("prefixId"), "The prefix of %s has only %d network(s), numbered from 0", from, Networks(v.c, from))
		}
		if other := taken[from][id]; other != "" {
			v.add(p("prefixId"), "%s already uses network %d", other, id)
		}
		if taken[from] == nil {
			taken[from] = map[int]string{}
		}
		taken[from][id] = i.Name
	}
}

func (v *checker) shaping() {
	seen := map[string]bool{}
	for _, s := range List(v.c.Shaping) {
		p := func(f string) []string { return at("shaping", s.Interface, f) }
		if i, ok := v.byName(s.Interface); !ok {
			v.add(at("shaping", s.Interface), "There is no interface named %q", s.Interface)
		} else if Unaddressed(i) {
			v.add(at("shaping", s.Interface), "%s has no address. Shape the interface that connects to the internet", s.Interface)
		}
		if seen[s.Interface] {
			v.add(at("shaping", s.Interface), "%q is used twice", s.Interface)
		}
		seen[s.Interface] = true
		for f, n := range map[string]int{"downloadMbit": s.DownloadMbit, "uploadMbit": s.UploadMbit} {
			if n < 1 || n > 100000 {
				v.add(p(f), "Enter a speed between 1 and 100000 Mbit/s")
			}
		}
		if s.Overhead != nil && (*s.Overhead < -64 || *s.Overhead > 256) {
			v.add(p("overhead"), "The overhead must be between -64 and 256 bytes")
		}
	}
}
