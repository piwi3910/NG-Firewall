package model

import (
	"net"
	"regexp"
	"strconv"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

var (
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	siteRE   = regexp.MustCompile(`^[^/?#%\\]{1,64}$`)
)

// ControllerAddress splits the address of a controller, and adds the usual
// port of its type.
func ControllerAddress(c api.Controller) (host, port string, ok bool) {
	host, port, err := net.SplitHostPort(c.Address)
	if err != nil {
		host, port = c.Address, map[api.ControllerType]string{api.ControllerTypeUnifi: "443", api.ControllerTypeOmada: "8043", api.ControllerTypeMikrotik: "443", api.ControllerTypeOpenwrt: "443", api.ControllerTypeSonic: "443", api.ControllerTypeSnmp: "161"}[c.Type]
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
		default:
			v.add(p("type"), "%q is not a kind of controller", c.Type)
		}
	}
	readOnly := map[string]bool{}
	for _, c := range List(v.c.Controllers) {
		readOnly[c.Name] = c.Type == api.ControllerTypeSnmp
	}
	for _, i := range v.c.Interfaces {
		for _, n := range List(i.Controllers) {
			if _, ok := known[n]; !ok {
				v.add(at("interfaces", i.Name, "controllers"), "There is no controller %q", n)
			} else if readOnly[n] {
				v.add(at("interfaces", i.Name, "controllers"), "%q is only read through SNMP. Create the VLAN there by hand", n)
			}
		}
		if len(List(i.Controllers)) > 0 && i.Type != api.InterfaceTypeVlan {
			v.add(at("interfaces", i.Name, "controllers"), "Only a VLAN can be created on switches")
		}
	}
}
