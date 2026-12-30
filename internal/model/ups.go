package model

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// HasUps tells whether the firewall watches a UPS.
func HasUps(c Config) bool { return c.Ups != nil && Str((*string)(c.Ups.Connection)) != "" }

// HasUpsCable tells whether the UPS is connected to this firewall.
func HasUpsCable(c Config) bool { return HasUps(c) && *c.Ups.Connection == api.UpsConnectionUsb }

// UpsDriver is the program that talks to a UPS on a cable.
func UpsDriver(u api.Ups) string {
	if u.Driver == nil || *u.Driver == "" {
		return string(api.UpsDriverUsbhidUps)
	}
	return string(*u.Driver)
}

// UpsServer is the host and port of the machine that shares the UPS.
func UpsServer(u api.Ups) string {
	s := Str(u.Server)
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "3493")
}

func (v *checker) ups() {
	u := v.c.Ups
	if u == nil {
		return
	}
	within(v, at("ups", "shutdownPercent"), u.ShutdownPercent, 0, 95)
	within(v, at("ups", "shutdownMinutes"), u.ShutdownMinutes, 0, 1440)
	if u.Driver != nil && *u.Driver != "" && !u.Driver.Valid() {
		v.add(at("ups", "driver"), "%q is not a kind of UPS", *u.Driver)
	}
	if !HasUps(v.c) {
		return
	}
	switch *u.Connection {
	case api.UpsConnectionUsb:
	case api.UpsConnectionNetwork:
		host, port, _ := net.SplitHostPort(UpsServer(*u))
		n, err := strconv.Atoi(port)
		if _, bad := netip.ParseAddr(host); bad != nil && !HostName(host) || err != nil || n < 1 || n > 65535 {
			v.add(at("ups", "server"), "Enter the host name or address of the machine with the UPS")
		}
		if (Str(u.Username) == "") != (Str(u.Password) == "") {
			v.add(at("ups", "username"), "Enter a user name and a password, or neither")
		}
	default:
		v.add(at("ups", "connection"), "%q is not a kind of connection", *u.Connection)
	}
}
