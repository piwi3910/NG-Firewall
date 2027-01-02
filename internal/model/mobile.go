package model

import (
	"regexp"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var (
	pinRE = regexp.MustCompile(`^[0-9]{4,8}$`)
	apnRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// DialsUp tells whether interfaces of type t get their address from a provider
// by dialling in.
func DialsUp(t api.InterfaceType) bool {
	return t == api.InterfaceTypePppoe || t == api.InterfaceTypeMobile
}

// Mobile returns the mobile settings of i, never nil.
func Mobile(i api.Interface) api.MobileSettings {
	if i.Mobile == nil {
		return api.MobileSettings{}
	}
	return *i.Mobile
}

func (v *checker) mobile() {
	monitors := map[string]api.Monitor{}
	for _, m := range List(v.c.Monitors) {
		monitors[m.Name] = m
	}
	for _, i := range v.c.Interfaces {
		p := func(f ...string) []string { return append(at("interfaces", i.Name), f...) }
		if i.Type != api.InterfaceTypeMobile {
			if i.Mobile != nil && *i.Mobile != (api.MobileSettings{}) {
				v.add(p("mobile"), "Only mobile interfaces have these settings")
			}
			continue
		}
		if i.Mode != api.InterfaceModeNone {
			v.add(p("mode"), "Set the mode to none. The provider assigns the address")
		}
		for f, s := range map[string]string{"username": Str(i.Username), "password": Str(i.Password)} {
			if len(s) > 255 || strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
				v.add(p(f), "The %s has characters that cannot be used", f)
			}
		}
		m := Mobile(i)
		if s := Str(m.Apn); s != "" && !apnRE.MatchString(s) {
			v.add(p("mobile", "apn"), "%q is not an access point name, such as internet", s)
		}
		if s := Str(m.Pin); s != "" && !pinRE.MatchString(s) {
			v.add(p("mobile", "pin"), "A PIN has 4 to 8 digits")
		}
		if n := Str(m.Monitor); n != "" {
			ref(v, monitors, "monitor", n, p("mobile", "monitor"))
			// A test without an interface would work again over the mobile
			// connection, and end its use at once.
			if x, ok := monitors[n]; ok && (Str(x.Interface) == "" || Str(x.Interface) == i.Name) {
				v.add(p("mobile", "monitor"), "%s must test the main internet connection. Choose that interface in the monitor", n)
			}
		}
	}
}
