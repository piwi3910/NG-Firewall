package model

import "github.com/piwi3910/NG-Firewall/internal/api"

// AccelerationInterface leads to the proxy that accelerates connections. It is
// in the zone of the tunnels, because connections to and from other sites pass
// through it instead of a tunnel. The proxy makes it.
const AccelerationInterface = "sdw0-fast"

// The proxy takes connections from other sites on the first of these ports, and
// tells other proxies on the second that it is there.
const (
	AccelerationPort      = 28010
	AccelerationHelloPort = 28011
)

// Acceleration returns the settings, never nil.
func Acceleration(c Config) api.Acceleration {
	if a := Sdwan(c).Acceleration; a != nil {
		return *a
	}
	return api.Acceleration{}
}

// Accelerates reports whether connections to other sites are accelerated.
func Accelerates(c Config) bool { return Bool(Acceleration(c).Enabled) && len(Overlay(c)) > 0 }

func (v *checker) acceleration() {
	a := Acceleration(v.c)
	if Bool(a.Enabled) && len(List(Cluster(v.c).Members)) > 1 {
		// Nothing decides yet which member runs the proxy.
		v.add(at("sdwan", "acceleration", "enabled"), "Acceleration does not work in a cluster yet. Turn it off, or remove the second member")
	}
	services := byKey(v.c.Services, func(s api.Service) string { return s.Name })
	refs(v, services, "service", List(a.Services), at("sdwan", "acceleration", "services"))
	refs(v, services, "service", List(a.ExceptServices), at("sdwan", "acceleration", "exceptServices"))
	refs(v, byKey(v.c.Addresses, func(o api.Address) string { return o.Name }), "address object", List(a.ExceptAddresses), at("sdwan", "acceleration", "exceptAddresses"))
}
