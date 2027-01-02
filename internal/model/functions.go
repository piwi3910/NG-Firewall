package model

import (
	"net/netip"
	"regexp"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var adapterRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,14}$`)

// ContainerAdapter is the adapter of a container that leads to the firewall.
const ContainerAdapter = "eth0"

// virtualFunctions checks the network adapters that containers have from a card with SR-IOV.
func (v *checker) virtualFunctions() {
	ifaces, used, addresses := map[string]api.Interface{}, map[string]int{}, map[string]string{}
	for _, i := range v.c.Interfaces {
		ifaces[i.Name] = i
		for _, s := range List(i.Addresses) {
			if p, err := netip.ParsePrefix(s); err == nil {
				addresses[p.Addr().String()] = i.Name
			}
		}
	}
	for _, x := range Containers(v.c) {
		names, router := map[string]bool{}, ""
		for _, f := range List(x.VirtualFunctions) {
			p := func(k string) []string { return at("containers", x.Name, "virtualFunctions", f.Name, k) }
			switch {
			case !adapterRE.MatchString(f.Name):
				v.add(p("name"), "Use up to 15 small letters, digits, dashes and underscores, starting with a letter")
			case f.Name == ContainerAdapter || f.Name == "lo" || f.Name == "all" || f.Name == "default":
				v.add(p("name"), "The container has an adapter %s already, or Linux uses that name itself. Choose another one, such as lan", f.Name)
			case names[f.Name]:
				v.add(p("name"), "%q is used twice", f.Name)
			}
			names[f.Name] = true
			ref(v, ifaces, "port", f.Interface, p("interface"))
			if i, ok := ifaces[f.Interface]; ok {
				most := 0
				if i.VirtualFunctions != nil {
					most = *i.VirtualFunctions
				}
				if !Bool(x.Disabled) {
					used[i.Name]++
				}
				switch {
				case i.Type != api.InterfaceTypeEthernet:
					v.add(p("interface"), "%s is no physical port. For a VLAN, choose its port here and set the VLAN", i.Name)
				case most == 0:
					v.add(p("interface"), "%s has no virtual functions. Set their number at the port first", i.Name)
				case used[i.Name] > most:
					v.add(p("interface"), "%s has %d virtual functions, and others have them all", i.Name, most)
				}
			}
			if f.Vlan != nil && (*f.Vlan < 1 || *f.Vlan > 4094) {
				v.add(p("vlan"), "The VLAN ID must be between 1 and 4094")
			}
			n, err := netip.ParsePrefix(Str(f.Address))
			if Str(f.Address) != "" {
				if err != nil {
					v.add(p("address"), "%q is not an address with prefix length, such as 192.168.10.20/24", *f.Address)
				} else {
					if other, dup := addresses[n.Addr().String()]; dup {
						v.add(p("address"), "%s already has this address", other)
					}
					addresses[n.Addr().String()] = x.Name
					if own, ok := ContainerNetwork(v.c, x); ok && own.Overlaps(n) {
						v.add(p("address"), "%s is also the network of %s, where the container is already. It can only have one adapter in a network", n.Masked(), x.Interface)
					}
				}
			}
			if g := Str(f.Gateway); g != "" {
				a, bad := netip.ParseAddr(g)
				switch {
				case bad != nil:
					v.add(p("gateway"), "%q is not an address", g)
				case err != nil || !n.Contains(a) || n.Addr() == a:
					v.add(p("gateway"), "The router has to be another address in the network of this adapter, such as 192.168.10.1 with the address 192.168.10.20/24")
				case router != "":
					v.add(p("gateway"), "%s leads to the other networks already", router)
				}
				router = f.Name
			}
		}
	}
}
