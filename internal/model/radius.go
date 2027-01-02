package model

import (
	"net/netip"
	"regexp"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// RadiusServer is the name in the certificate of the RADIUS server. Devices
// only compare it, so it is the same on every firewall.
const RadiusServer = "radius.ngfw.internal"

// Both programs that must agree on a secret read these characters alike.
var radiusSecretRE = regexp.MustCompile(`^[A-Za-z0-9!#$%&()*+,./:;<=>?@^_|~-]{16,64}$`)

// RadiusOn reports whether the built-in RADIUS server runs. Unless somebody decided that,
// it does while a Wi-Fi network of ours needs it.
func RadiusOn(c Config) bool {
	if e := RadiusSettings(c).Enabled; e != nil {
		return *e
	}
	return WifiAccounts(c)
}

// RadiusClients lists the access points and switches.
func RadiusClients(c Config) []api.RadiusClient {
	if c.RadiusClients == nil {
		return nil
	}
	return *c.RadiusClients
}

// NetworkAccounts lists the names and passwords for joining the network.
func NetworkAccounts(c Config) []api.NetworkAccount {
	if c.NetworkAccounts == nil {
		return nil
	}
	return *c.NetworkAccounts
}

// RadiusNetwork reads the address of an access point or switch.
func RadiusNetwork(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast() && !a.Is4In6()
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err == nil && p.Bits() > 0 && !p.Addr().Is4In6()
}

func (v *checker) vlan(id *int, path []string) {
	if id != nil && (*id < 1 || *id > 4094) {
		v.add(path, "A VLAN is a number from 1 to 4094")
	}
}

func (v *checker) radius() {
	c := v.c
	if r := c.Radius; r != nil {
		refs(v, byName(c.Zones, func(z api.Zone) string { return z.Name }), "zone", List(r.From), at("radius", "from"))
		if Bool(r.Enabled) && len(List(r.From)) == 0 && !WifiAccounts(c) {
			v.add(at("radius", "from"), "Choose the zones with the access points and switches")
		}
		v.certificateFor(Str(r.Certificate), "", at("radius", "certificate"))
	}
	keys(v, "radiusClients", RadiusClients(c), func(x api.RadiusClient) string { return x.Name }, nameRE, nameRule)
	seen := map[netip.Prefix]string{}
	for _, x := range RadiusClients(c) {
		p := func(f string) []string { return at("radiusClients", x.Name, f) }
		if n, ok := RadiusNetwork(x.Address); !ok {
			v.add(p("address"), "Enter the IP address of the access point or switch, or a network such as 192.168.1.0/28")
		} else if other, dup := seen[n]; dup {
			v.add(p("address"), "%s already has this address", other)
		} else {
			seen[n] = x.Name
		}
		if s := Str(x.Secret); !radiusSecretRE.MatchString(s) {
			v.add(p("secret"), "Use 16 to 64 letters, digits and signs, without spaces, quotes and brackets")
		}
	}
	users := byName(c.Users, func(u api.User) string { return u.Name })
	keys(v, "networkAccounts", NetworkAccounts(c), func(x api.NetworkAccount) string { return x.Name }, userRE, "Use letters, digits, dots, dashes, underscores and @")
	for _, x := range NetworkAccounts(c) {
		p := func(f string) []string { return at("networkAccounts", x.Name, f) }
		if Str(x.User) != "" {
			ref(v, users, "user", *x.User, p("user"))
		}
		if x.Name == "DEFAULT" {
			v.add(p("name"), "The RADIUS server uses this name for everybody. Choose another")
		}
		if s := Str(x.Password); len(s) < 8 || len(s) > 128 {
			v.add(p("password"), "Enter a password of 8 to 128 characters")
		}
		v.end(x.Expires, p("expires"))
		v.vlan(x.Vlan, p("vlan"))
	}
	for _, d := range c.Devices {
		if Bool(d.Admit) && len(List(d.Macs)) == 0 {
			v.add(at("devices", d.Name, "macs"), "To join without a password, the device needs a hardware address here")
		}
		v.vlan(d.Vlan, at("devices", d.Name, "vlan"))
	}
}
