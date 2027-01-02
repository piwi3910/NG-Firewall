package model

import (
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// UsesLldp tells whether any port talks to the device at the other end.
func UsesLldp(c Config) bool {
	return slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return Bool(i.Lldp) })
}

func (v *checker) lldp() {
	for _, i := range v.c.Interfaces {
		if Bool(i.Lldp) && i.Type != api.InterfaceTypeEthernet {
			v.add(at("interfaces", i.Name, "lldp"), "Only physical ports have another end to talk to. Turn this on at the ports below %s", i.Name)
		}
	}
}
