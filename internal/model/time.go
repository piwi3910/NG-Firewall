package model

import (
	"encoding/hex"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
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
	ptp := map[string]string{} // who uses it on an interface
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
			if s.Type == api.TimeSourceTypePtp {
				if Str(s.Device) != "" {
					v.add(p("device"), "A PTP server has an interface, not a device")
				}
				v.precise(p, Str(s.Interface), s.Domain, s.Transport, s.Delay)
			} else {
				v.timeDevice(p("device"), Str(s.Device))
			}
		}
		if s.Type != api.TimeSourceTypePtp && (Str(s.Interface) != "" || s.Domain != nil || Word(s.Transport) != "" || Word(s.Delay) != "") {
			v.add(p("type"), "Only a ptp source has an interface, a domain, a transport and a delay")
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
		if i := Str(s.Interface); i != "" {
			if by := ptp[i]; by != "" {
				v.add(p("interface"), "%s already uses PTP on %s", by, i)
			}
			ptp[i] = s.Name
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
	served := map[string]bool{}
	for _, s := range List(v.c.PtpServers) {
		p := func(f string) []string { return at("ptpServers", s.Interface, f) }
		if served[s.Interface] {
			v.add(at("ptpServers", s.Interface), "%q is used twice", s.Interface)
		}
		served[s.Interface] = true
		v.precise(p, s.Interface, s.Domain, s.Transport, s.Delay)
		if n := s.PerSecond; n != nil && (*n < 1 || *n > 128 || *n&(*n-1) != 0) {
			v.add(p("perSecond"), "Choose 1, 2, 4, 8, 16, 32, 64 or 128")
		}
		within(v, p("priority"), s.Priority, 0, 255)
		if by := ptp[s.Interface]; by != "" && !Bool(s.Disabled) {
			v.add(p("interface"), "The time source %s follows a PTP server on %s. Only one of both can work there", by, s.Interface)
		}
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

// precise checks what a client and a server of PTP have in common.
func (v *checker) precise(p func(string) []string, name string, domain *int, transport *api.PtpTransport, delay *api.PtpDelay) {
	within(v, p("domain"), domain, 0, 127)
	if x := Word(transport); x != "" && !x.Valid() {
		v.add(p("transport"), "%q is not ipv4, ipv6 or ethernet", x)
	}
	if x := Word(delay); x != "" && !x.Valid() {
		v.add(p("delay"), "%q is not end-to-end or peer-to-peer", x)
	}
	i, ok := v.byName(name)
	switch {
	case name == "":
		v.add(p("interface"), "Choose the interface")
	case !ok:
		v.add(p("interface"), "There is no interface named %q", name)
	case i.Type == api.InterfaceTypeBridge:
		v.add(p("interface"), "%s is a bridge, which can't tell when a packet leaves. Choose one of its ports, with the transport ethernet", name)
	case !PtpCan(i):
		v.add(p("interface"), "PTP needs a port, a VLAN or a bond")
	case (Word(transport) == "" || *transport == api.PtpTransportIpv4) && i.Mode == api.InterfaceModeNone:
		v.add(p("transport"), "%s has no IPv4 address. Choose ethernet, or ipv6 if it has such an address", name)
	case Word(transport) == api.PtpTransportIpv6 && IPv6Mode(i) == api.InterfaceIpv6ModeOff:
		v.add(p("transport"), "%s has no IPv6 address. Choose another transport", name)
	}
}

// Word returns the value of a setting with fixed choices, or nothing when it is not set.
func Word[T ~string](p *T) T {
	if p == nil {
		return ""
	}
	return *p
}

// PtpCan reports whether PTP can work on a kind of interface.
func PtpCan(i api.Interface) bool {
	return i.Type == api.InterfaceTypeEthernet || i.Type == api.InterfaceTypeVlan || i.Type == api.InterfaceTypeBond
}

// PtpServers returns the interfaces that give the time with PTP.
func PtpServers(c Config) []api.PtpServer {
	return slices.DeleteFunc(slices.Clone(List(c.PtpServers)), func(s api.PtpServer) bool { return Bool(s.Disabled) })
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
