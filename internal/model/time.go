package model

import (
	"encoding/hex"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// maxTimeSources keeps the short names that chrony uses for devices unique.
const maxTimeSources = 32

// deviceRE leaves out what has a meaning in the files of other programs.
var deviceRE = regexp.MustCompile(`^/dev(/[A-Za-z0-9_:+@,-][A-Za-z0-9._:+@,-]*)+$`)

// ServesTime tells whether devices may ask this firewall for the time.
func ServesTime(c Config) bool {
	return slices.ContainsFunc(c.Zones, func(z api.Zone) bool {
		return z.Access != nil && slices.Contains(*z.Access, api.ZoneAccessNtp) && len(z.Interfaces) > 0
	})
}

// TimeSources returns the time sources in use.
func TimeSources(c Config) []api.TimeSource {
	return slices.DeleteFunc(slices.Clone(List(c.TimeSources)), func(s api.TimeSource) bool { return Bool(s.Disabled) })
}

// AsksServer tells whether a time source is somewhere on the network.
func AsksServer(s api.TimeSource) bool {
	return s.Type == api.TimeSourceTypeServer || s.Type == api.TimeSourceTypePool
}

// TimeServers lists the names and addresses of all time servers that the
// firewall asks.
func TimeServers(c Config) []string {
	out := slices.Clone(c.Ntp.Servers)
	for _, s := range TimeSources(c) {
		if AsksServer(s) {
			out = append(out, Str(s.Address))
		}
	}
	return out
}

// TimeSecret returns the bytes of a key, or false when they are not readable.
func TimeSecret(k api.TimeKey) ([]byte, bool) {
	if h, ok := strings.CutPrefix(Str(k.Secret), "HEX:"); ok {
		b, err := hex.DecodeString(h)
		return b, err == nil && len(b) > 0
	}
	return []byte(Str(k.Secret)), Str(k.Secret) != ""
}

func (v *checker) time() {
	known := map[string]api.TimeKey{}
	for _, k := range List(v.c.TimeKeys) {
		p := at("timeKeys", k.Id)
		if n, err := strconv.Atoi(k.Id); err != nil || strconv.Itoa(n) != k.Id || n < 1 || n > 65535 {
			v.add(p, "%q is not a number between 1 and 65535", k.Id)
		}
		if _, dup := known[k.Id]; dup {
			v.add(p, "%q is used twice", k.Id)
		}
		known[k.Id] = k
		if !k.Type.Valid() {
			v.add(join(p, "type"), "%q is not a way to sign answers", k.Type)
		}
		if b, ok := TimeSecret(k); !ok {
			v.add(join(p, "secret"), "Enter the secret that both sides know. After HEX: only pairs of hexadecimal digits can follow")
		} else if len(b) > 64 {
			v.add(join(p, "secret"), "The secret can have up to 64 characters")
		}
	}

	sources := List(v.c.TimeSources)
	if len(sources) > maxTimeSources {
		v.add(at("timeSources"), "There can be up to %d time sources", maxTimeSources)
	}
	seen, used, asked := map[string]bool{}, map[string]string{}, map[string]bool{}
	for _, a := range v.c.Ntp.Servers {
		asked[strings.ToLower(a)] = true
	}
	pulse, other := "", len(v.c.Ntp.Servers) > 0
	for _, s := range sources {
		p := func(f string) []string { return at("timeSources", s.Name, f) }
		if !nameRE.MatchString(s.Name) {
			v.add(at("timeSources", s.Name), "%q is not a valid name. %s", s.Name, nameRule)
		}
		if seen[s.Name] {
			v.add(at("timeSources", s.Name), "%q is used twice", s.Name)
		}
		seen[s.Name] = true
		if !s.Type.Valid() {
			v.add(p("type"), "%q is not a kind of time source", s.Type)
			continue
		}
		if AsksServer(s) {
			v.timeServer(s, known, p)
		} else {
			for f, x := range map[string]string{"address": Str(s.Address), "key": Str(s.Key)} {
				if x != "" {
					v.add(p(f), "Only a server or a pool has this")
				}
			}
			if Bool(s.Nts) {
				v.add(p("nts"), "Only a server or a pool has this")
			}
			v.timeDevice(p("device"), Str(s.Device))
		}
		if Str(s.PulseDevice) != "" {
			if s.Type != api.TimeSourceTypeGps {
				v.add(p("pulseDevice"), "Only a gps source has a separate pulse")
			} else {
				v.timeDevice(p("pulseDevice"), *s.PulseDevice)
			}
		}
		if s.OffsetMs != nil && s.Type != api.TimeSourceTypeGps && s.Type != api.TimeSourceTypeClock {
			v.add(p("offsetMs"), "Only a gps or clock source has an offset")
		} else {
			within(v, p("offsetMs"), s.OffsetMs, -60000, 60000)
		}
		if Bool(s.Disabled) {
			continue
		}
		if a := strings.ToLower(Str(s.Address)); AsksServer(s) && a != "" {
			if asked[a] {
				v.add(p("address"), "%s is a time server already. Remove it there or here", a)
			}
			asked[a] = true
		}
		for f, d := range map[string]string{"device": Str(s.Device), "pulseDevice": Str(s.PulseDevice)} {
			if by := used[d]; d != "" && by != "" {
				v.add(p(f), "%s already uses %s", by, d)
			} else if d != "" {
				used[d] = s.Name
			}
		}
		if s.Type == api.TimeSourceTypePulse {
			pulse = s.Name
		} else {
			other = true
		}
	}
	if pulse != "" && !other {
		v.add(at("timeSources", pulse), "A pulse only marks the seconds. Add a time server or a receiver that tells the time")
	}
	if n := Str(v.c.Ntp.Certificate); n != "" {
		ref(v, byName(Items(v.c.Certificates), func(x api.Certificate) string { return x.Name }), "certificate", n, at("ntp", "certificate"))
		if !ServesTime(v.c) {
			v.add(at("ntp", "certificate"), "No zone may ask this firewall for the time. Give one access to ntp first")
		}
	}
	if Bool(v.c.Ntp.Intercept) && !ServesTime(v.c) {
		v.add(at("ntp", "intercept"), "No zone may ask this firewall for the time. Give one access to ntp first")
	}
}

func (v *checker) timeServer(s api.TimeSource, known map[string]api.TimeKey, p func(string) []string) {
	a := Str(s.Address)
	_, err := netip.ParseAddr(a)
	switch {
	case a == "":
		v.add(p("address"), "Enter the name or address of the time server")
	case err != nil && !HostName(a):
		v.add(p("address"), "%q is not a host name or IP address", a)
	}
	if Str(s.Device) != "" {
		v.add(p("device"), "A time server has no device")
	}
	if Str(s.Key) != "" {
		ref(v, known, "time key", *s.Key, p("key"))
		if Bool(s.Nts) {
			v.add(p("key"), "Use a key or NTS, not both")
		}
	}
}

func (v *checker) timeDevice(p []string, d string) {
	if d == "" {
		v.add(p, "Choose the device")
	} else if !deviceRE.MatchString(d) {
		v.add(p, "%q is not a device, such as /dev/ttyUSB0", d)
	}
}
