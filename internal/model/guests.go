package model

import (
	"net/url"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// The page where guests sign in answers on these ports, without and with TLS.
const (
	GuestPort       = 28006
	GuestSecurePort = 28007
)

const defaultGuestHours = 24

// Guests returns the settings of guest access with every default filled in, and
// whether it is on.
func Guests(c Config) (api.GuestAccess, bool) {
	var g api.GuestAccess
	if c.GuestAccess != nil {
		g = *c.GuestAccess
	}
	if g.Hours == nil {
		g.Hours = Ptr(defaultGuestHours)
	}
	if Str(g.Title) == "" {
		g.Title = Ptr("Guest Wi-Fi")
	}
	return g, Bool(g.Enabled)
}

// GuestInterfaces lists the interfaces whose devices sign in, or nothing while
// guest access is off.
func GuestInterfaces(c Config) []string {
	g, on := Guests(c)
	if !on {
		return nil
	}
	var out []string
	for _, z := range c.Zones {
		if slices.Contains(List(g.Zones), z.Name) {
			out = append(out, z.Interfaces...)
		}
	}
	return out
}

// GuestName is the name of the page, or nothing when it has no certificate.
func GuestName(c Config) string {
	g, _ := Guests(c)
	for _, x := range Items(c.Certificates) {
		if x.Name != Str(g.Certificate) {
			continue
		}
		for _, d := range CertificateNames(x) {
			if !strings.HasPrefix(d, "*.") {
				return strings.ToLower(strings.TrimSuffix(d, "."))
			}
		}
	}
	return ""
}

// GuestExempt lists the devices that never sign in.
func GuestExempt(c Config) []api.Device {
	g, _ := Guests(c)
	return slices.DeleteFunc(slices.Clone(c.Devices), func(d api.Device) bool { return !slices.Contains(List(g.Devices), d.Name) })
}

func (v *checker) guests() {
	if v.c.GuestAccess == nil {
		return
	}
	c := v.c
	g, on := Guests(c)
	p := func(f string) []string { return at("guestAccess", f) }
	refs(v, byName(c.Zones, func(z api.Zone) string { return z.Name }), "zone", List(g.Zones), p("zones"))
	refs(v, byName(c.Addresses, func(a api.Address) string { return a.Name }), "address object", List(g.Allow), p("allow"))
	refs(v, byName(c.Devices, func(d api.Device) string { return d.Name }), "device", List(g.Devices), p("devices"))
	people := byName(c.Users, func(u api.User) string { return u.Name })
	for _, x := range c.Groups {
		people[x.Name] = api.User{}
	}
	refs(v, people, "user or group", List(g.Users), p("users"))
	methods := List(g.Methods)
	for i, m := range methods {
		if !m.Valid() {
			v.add(p("methods"), "%q is not a method. Use terms, voucher or user", m)
		} else if slices.Contains(methods[:i], m) {
			v.add(p("methods"), "%q is listed twice", m)
		}
	}
	if *g.Hours < 1 || *g.Hours > 8760 {
		v.add(p("hours"), "Use 1 to 8760 hours")
	}
	for f, x := range map[string]struct {
		text string
		most int
	}{"title": {*g.Title, 60}, "welcome": {Str(g.Welcome), 1000}, "terms": {strings.Join(List(g.Terms), ""), 50000}} {
		if len(x.text) > x.most {
			v.add(p(f), "This is too long. Use up to %d characters", x.most)
		}
	}
	if d := Str(g.Destination); d != "" {
		if u, err := url.Parse(d); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil {
			v.add(p("destination"), "%q is not a web address, such as https://example.com", d)
		}
	}
	if x := Str(g.Certificate); x != "" {
		ref(v, byName(Items(c.Certificates), func(x api.Certificate) string { return x.Name }), "certificate", x, p("certificate"))
		if slices.ContainsFunc(Items(c.Certificates), func(o api.Certificate) bool { return o.Name == x }) && GuestName(c) == "" {
			v.add(p("certificate"), "%s is only for names that start with *. The page needs a certificate with a full name", x)
		}
	}
	if !on {
		return
	}
	if len(List(g.Zones)) == 0 {
		v.add(p("zones"), "Choose the zones with guests")
	}
	if len(methods) == 0 {
		v.add(p("methods"), "Choose how guests get in")
	}
	if slices.Contains(methods, api.GuestAccessMethodsUser) {
		if Str(g.Certificate) == "" {
			v.add(p("certificate"), "Choose a certificate. Without one, others on the Wi-Fi could read the passwords")
		}
		if len(List(g.Users)) == 0 {
			v.add(p("users"), "Choose the users and groups that may sign in")
		}
	}
	vrfOf := VrfOf(c)
	for _, z := range c.Zones {
		if !slices.Contains(List(g.Zones), z.Name) {
			continue
		}
		if !slices.Contains(List(z.Access), api.ZoneAccessDns) {
			v.add(p("zones"), "Give the zone %s access to dns. Devices look up a name before they show the page", z.Name)
		}
		for _, n := range z.Interfaces {
			i, ok := FindInterface(c, n)
			switch {
			case !ok:
			case !CarriesEthernet(i.Type):
				v.add(p("zones"), "%s in zone %s is a tunnel or a connection to a provider. Guests are recognised by their hardware address, which is not visible there", n, z.Name)
			case !FirstIPv4(i).IsValid():
				v.add(p("zones"), "%s in zone %s needs a fixed IPv4 address for the page", n, z.Name)
			case vrfOf[n] != "":
				v.add(p("zones"), "%s is in VRF %s. The page works only in the main routing table", n, vrfOf[n])
			}
		}
	}
}
