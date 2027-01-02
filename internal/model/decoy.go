package model

import (
	"net/netip"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// DecoyPort is where the firewall takes the connections to its decoys.
const DecoyPort = 28013

// decoyServices are those that attackers try first.
var decoyServices = []struct {
	name  api.DecoyServices
	port  int
	title string
}{
	{api.DecoyServicesFtp, 21, "FTP"}, {api.DecoyServicesSsh, 22, "SSH"}, {api.DecoyServicesTelnet, 23, "Telnet"}, {api.DecoyServicesHttp, 80, "HTTP"},
	{api.DecoyServicesHttps, 443, "HTTPS"}, {api.DecoyServicesSmb, 445, "SMB"}, {api.DecoyServicesMssql, 1433, "SQL Server"}, {api.DecoyServicesMysql, 3306, "MySQL"},
	{api.DecoyServicesRdp, 3389, "RDP"}, {api.DecoyServicesVnc, 5900, "VNC"}, {api.DecoyServicesHttpAlt, 8080, "HTTP"},
}

// DecoyPorts are the ports that a decoy seems to offer. The rest stays silent,
// as behind a firewall.
func DecoyPorts(c Config) []int {
	var out []int
	for _, s := range decoyServices {
		if c.Decoy == nil || len(List(c.Decoy.Services)) == 0 || slices.Contains(*c.Decoy.Services, s.name) {
			out = append(out, s.port)
		}
	}
	return out
}

// DecoyTitle is the name of the service on a port of a decoy.
func DecoyTitle(port int) string {
	for _, s := range decoyServices {
		if s.port == port {
			return s.title
		}
	}
	return "TCP"
}

// HitTime is how long a sender stays in an object of the type honeypot.
func HitTime(a api.Address) time.Duration {
	if h := Int(a.HitHours); h > 0 {
		return time.Duration(h) * time.Hour
	}
	return 24 * time.Hour
}

// Decoys lists the addresses where the firewall pretends to be a computer.
func Decoys(c Config) []netip.Addr {
	if c.Decoy == nil || !Bool(c.Decoy.Enabled) {
		return nil
	}
	var out []netip.Addr
	for _, s := range List(c.Decoy.Addresses) {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			out = append(out, a)
		}
	}
	return out
}

// decoyInterface finds the interface with the network of a. Where the address of the
// firewall comes from another router, only people know the network, so it can be
// named, and the network is missing in the answer.
func decoyInterface(c Config, a netip.Addr) (int, netip.Prefix) {
	for n, i := range c.Interfaces {
		if !CarriesEthernet(i.Type) || i.Mode != api.InterfaceModeStatic {
			continue
		}
		for _, s := range List(i.Addresses) {
			if p, err := netip.ParsePrefix(s); err == nil && p.Contains(a) && p.Bits() < 32 {
				return n, p
			}
		}
	}
	if c.Decoy != nil && Str(c.Decoy.Interface) != "" {
		return slices.IndexFunc(c.Interfaces, func(i api.Interface) bool {
			return i.Name == *c.Decoy.Interface && i.Mode == api.InterfaceModeDhcp && CarriesEthernet(i.Type)
		}), netip.Prefix{}
	}
	return -1, netip.Prefix{}
}

// withDecoys gives the interfaces the addresses of the decoys, so everything
// that follows an interface also follows them, such as a cluster.
func withDecoys(c Config) Config {
	cloned := false
	for _, a := range Decoys(c) {
		n, _ := decoyInterface(c, a)
		own := netip.PrefixFrom(a, 32).String()
		if n < 0 || slices.Contains(List(c.Interfaces[n].Addresses), own) {
			continue
		}
		if !cloned {
			c.Interfaces, cloned = slices.Clone(c.Interfaces), true
		}
		as := append(slices.Clone(List(c.Interfaces[n].Addresses)), own)
		c.Interfaces[n].Addresses = &as
	}
	return c
}

func (v *checker) decoy() {
	if v.c.Decoy == nil {
		return
	}
	refs(v, byName(v.c.Addresses, func(a api.Address) string { return a.Name }), "address object", List(v.c.Decoy.Exceptions), at("decoy", "exceptions"))
	for _, s := range List(v.c.Decoy.Services) {
		if !s.Valid() {
			v.add(at("decoy", "services"), "%q is not a service of a decoy", s)
		}
	}
	p := at("decoy", "addresses")
	c := effective(v.c)
	list := List(v.c.Decoy.Addresses)
	if name := Str(v.c.Decoy.Interface); name != "" {
		if i, ok := FindInterface(c, name); !ok || i.Mode != api.InterfaceModeDhcp || !CarriesEthernet(i.Type) {
			v.add(at("decoy", "interface"), "%q is not an interface that gets its address with DHCP. Decoys on other networks need no interface", name)
		}
	}
	if Bool(v.c.Decoy.Enabled) && len(list) == 0 {
		v.add(p, "Add a free address on one of your networks")
	}
	for k, s := range list {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			v.add(p, "%q is not an IPv4 address, such as 192.168.1.250", s)
			continue
		}
		if slices.Contains(list[:k], s) {
			v.add(p, "%s is there twice", s)
			continue
		}
		n, network := decoyInterface(c, a)
		if n < 0 {
			v.add(p, "%s is not on a network of an interface with a fixed address. If another router gives the firewall its address there, choose that interface too", s)
			continue
		}
		i := c.Interfaces[n]
		if VrfOf(c)[i.Name] != "" {
			v.add(p, "%s is on %s, which is in a VRF. Decoys work only in the main routing table", s, i.Name)
		}
		if network.IsValid() && (a == network.Masked().Addr() || !network.Contains(a.Next())) {
			v.add(p, "%s is the first or last address of its network, which no computer can have", s)
		}
		for _, x := range c.Interfaces {
			for _, y := range List(x.Addresses) {
				// The one with 32 bits is from withDecoys.
				if o, err := netip.ParsePrefix(y); err == nil && o.Addr() == a && o.Bits() < 32 {
					v.add(p, "%s belongs to the firewall itself", s)
				}
			}
		}
		for _, d := range c.Dhcp {
			from, e1 := netip.ParseAddr(d.Start)
			to, e2 := netip.ParseAddr(d.End)
			if e1 == nil && e2 == nil && from.Compare(a) <= 0 && a.Compare(to) <= 0 {
				v.add(p, "The DHCP server of %s hands out %s. Choose an address outside its range", d.Interface, s)
			}
			for _, r := range List(d.Reservations) {
				if r.Address == s {
					v.add(p, "%s is reserved for %s", s, r.Name)
				}
			}
		}
		for _, x := range c.Devices {
			if slices.Contains(List(x.Addresses), s) {
				v.add(p, "%s belongs to the device %s", s, x.Name)
			}
		}
	}
}
