package model

import (
	"cmp"
	"net"
	"regexp"
	"strconv"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var (
	siteRE = regexp.MustCompile(`^[^/?#%\\]{1,64}$`)
)

var (
	// usualPorts of what has an address of its own.
	usualPorts = map[api.ControllerType]string{api.ControllerTypeOmada: "8043", api.ControllerTypeSnmp: "161"}
	services   = map[api.ControllerType]string{api.ControllerTypeMeraki: "api.meraki.com", api.ControllerTypeNebula: "api.nebula.zyxel.com"}
)

// CanReboot tells whether the firewall can restart devices of this kind.
func CanReboot(t api.ControllerType) bool {
	return t != api.ControllerTypeSnmp && t != api.ControllerTypeSonic
}

// CanSwitch tells whether the firewall can turn interfaces there on and off.
func CanSwitch(t api.ControllerType) bool { return t != api.ControllerTypeAruba }

// ReadOnly tells whether the firewall can't change VLANs on this kind of controller.
func ReadOnly(t api.ControllerType) bool {
	return t == api.ControllerTypeSnmp || t == api.ControllerTypeAruba || t == api.ControllerTypeRuckus
}

// ControllerAddress splits the address of a controller, and adds what is usual
// for its type.
func ControllerAddress(c api.Controller) (host, port string, ok bool) {
	at := cmp.Or(c.Address, services[c.Type])
	host, port, err := net.SplitHostPort(at)
	if err != nil {
		host, port = at, cmp.Or(usualPorts[c.Type], "443")
	}
	n, err := strconv.Atoi(port)
	return host, port, err == nil && n > 0 && n < 65536 && host != "" && HostOrAddress(host)
}

func (v *checker) controllers() {
	known := keys(v, "controllers", List(v.c.Controllers), func(c api.Controller) string { return c.Name }, nameRE, nameRule)
	for _, c := range List(v.c.Controllers) {
		p := func(f string) []string { return at("controllers", c.Name, f) }
		if _, _, ok := ControllerAddress(c); !ok {
			v.add(p("address"), "%q is not an address, such as 192.168.1.5 or 192.168.1.5:8443", c.Address)
		}
		if s := Str(c.Certificate); s != "" && !sha256RE.MatchString(s) {
			v.add(p("certificate"), "A fingerprint has 64 digits and letters a to f. A scan of the controller tells it")
		}
		if s := Str(c.Site); s != "" && !siteRE.MatchString(s) {
			v.add(p("site"), "%q is not the name of a site", s)
		}
		account := Str(c.Username) != "" && Str(c.Password) != ""
		switch c.Type {
		case api.ControllerTypeUnifi:
			if !account && Str(c.Key) == "" {
				v.add(p("username"), "Give a local account of the controller, or an API key")
			}
		case api.ControllerTypeOmada:
			if Str(c.Key) == "" {
				v.add(p("key"), "Give an API key, or the client ID and client secret of an application")
			}
		case api.ControllerTypeMikrotik, api.ControllerTypeOpenwrt, api.ControllerTypeSonic:
			if !account {
				v.add(p("username"), "Give a user of the device and its password")
			}
		case api.ControllerTypeSnmp:
			if !account && Str(c.Key) == "" {
				v.add(p("username"), "Give a user of SNMP version 3 and its password, or the community of version 2c")
			}
			if s := Str(c.Password); account && len(s) < 8 {
				v.add(p("password"), "SNMP version 3 needs a password with at least 8 characters")
			}
		case api.ControllerTypeMeraki, api.ControllerTypeNebula:
			if Str(c.Key) == "" {
				v.add(p("key"), "Give an API key")
			}
		case api.ControllerTypeAruba, api.ControllerTypeRuckus:
			if Str(c.ClientId) == "" || Str(c.Key) == "" {
				v.add(p("clientId"), "Give the client ID and the client secret")
			}
			if c.Type == api.ControllerTypeRuckus && Str(c.Site) == "" {
				v.add(p("site"), "Give the tenant ID as the site")
			}
		default:
			v.add(p("type"), "%q is not a kind of controller", c.Type)
		}
	}
	readOnly := map[string]bool{}
	for _, c := range List(v.c.Controllers) {
		readOnly[c.Name] = ReadOnly(c.Type)
	}
	for _, i := range v.c.Interfaces {
		for _, n := range List(i.Controllers) {
			if _, ok := known[n]; !ok {
				v.add(at("interfaces", i.Name, "controllers"), "There is no controller %q", n)
			} else if readOnly[n] {
				v.add(at("interfaces", i.Name, "controllers"), "The firewall cannot create VLANs on %q. Create the VLAN there by hand", n)
			}
		}
		if len(List(i.Controllers)) > 0 && i.Type != api.InterfaceTypeVlan {
			v.add(at("interfaces", i.Name, "controllers"), "Only a VLAN can be created on switches")
		}
	}
}
