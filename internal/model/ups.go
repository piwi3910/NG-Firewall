package model

import (
	"net"
	"net/netip"
	"strconv"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// HasUps tells whether the firewall watches a UPS.
func HasUps(c Config) bool { return c.Ups != nil && Str((*string)(c.Ups.Connection)) != "" }

// HasUpsCable tells whether the UPS is connected to this firewall.
func HasUpsCable(c Config) bool { return HasUps(c) && *c.Ups.Connection == api.UpsConnectionUsb }

// HasUpsDriver tells whether this firewall talks to the UPS itself.
func HasUpsDriver(c Config) bool {
	return HasUpsCable(c) || HasUps(c) && *c.Ups.Connection == api.UpsConnectionSnmp
}

// UpsDriver is the program that talks to a UPS on a cable.
func UpsDriver(u api.Ups) string {
	if u.Driver == nil || *u.Driver == "" {
		return string(api.UpsDriverUsbhidUps)
	}
	return string(*u.Driver)
}

// UpsServer is the host and port of the machine that shares the UPS, or of its
// network card.
func UpsServer(u api.Ups) string {
	s := Str(u.Server)
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	port := "3493"
	if u.Connection != nil && *u.Connection == api.UpsConnectionSnmp {
		port = "161"
	}
	return net.JoinHostPort(s, port)
}

// UpsSnmpVersion is the version of SNMP that the network card of the UPS gets.
func UpsSnmpVersion(u api.Ups) api.UpsSnmpVersion {
	if Str((*string)(u.SnmpVersion)) == "" {
		return api.UpsSnmpVersionV3
	}
	return *u.SnmpVersion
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
	// Programs read these from a file, so they are checked even when not in use.
	known := func(name, x string, valid bool) {
		if x != "" && !valid {
			v.add(at("ups", name), "%q is not one of the choices", x)
		}
	}
	known("snmpVersion", Str((*string)(u.SnmpVersion)), u.SnmpVersion != nil && u.SnmpVersion.Valid())
	known("authentication", Str((*string)(u.Authentication)), u.Authentication != nil && u.Authentication.Valid())
	known("encryption", Str((*string)(u.Encryption)), u.Encryption != nil && u.Encryption.Valid())
	if !HasUps(v.c) {
		return
	}
	address := func(whose string) {
		host, port, _ := net.SplitHostPort(UpsServer(*u))
		n, err := strconv.Atoi(port)
		if _, bad := netip.ParseAddr(host); bad != nil && !HostName(host) || err != nil || n < 1 || n > 65535 {
			v.add(at("ups", "server"), "Enter the host name or address of %s", whose)
		}
	}
	switch *u.Connection {
	case api.UpsConnectionUsb:
	case api.UpsConnectionNetwork:
		address("the machine with the UPS")
		if (Str(u.Username) == "") != (Str(u.Password) == "") {
			v.add(at("ups", "username"), "Enter a user name and a password, or neither")
		}
	case api.UpsConnectionSnmp:
		address("the network card of the UPS")
		v.upsSnmp(*u)
	default:
		v.add(at("ups", "connection"), "%q is not a kind of connection", *u.Connection)
	}
}

func (v *checker) upsSnmp(u api.Ups) {
	secret := func(name, x string, least int) {
		switch {
		case x == SecretMask:
		case len(x) < least:
			v.add(at("ups", name), "SNMP version 3 needs a password with at least %d characters", least)
		case len(x) > 200 || !snmpSecretRE.MatchString(x):
			v.add(at("ups", name), "Use letters, digits and signs, without spaces, quotes and backslashes")
		}
	}
	if UpsSnmpVersion(u) != api.UpsSnmpVersionV3 {
		if c := Str(u.Community); c == "" {
			v.add(at("ups", "community"), "Enter the community that the network card of the UPS expects")
		} else {
			secret("community", c, 1)
		}
		return
	}
	if name := Str(u.Username); name == "" {
		v.add(at("ups", "username"), "Enter the SNMP user that is set up on the network card of the UPS")
	} else if len(name) > 32 || !snmpSecretRE.MatchString(name) {
		v.add(at("ups", "username"), "Use at most 32 letters, digits and signs, without spaces, quotes and backslashes")
	}
	secret("password", Str(u.Password), 8)
	if e := Str(u.EncryptionPassword); e != "" {
		secret("encryptionPassword", e, 8)
	}
}
