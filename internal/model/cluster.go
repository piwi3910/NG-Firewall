package model

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// Ports and addresses that the members of a cluster use between them. The
// addresses are only ever on the cable between the two.
const (
	ClusterSyncPort      = 8445 // configuration
	ClusterHeartbeatPort = 8446
	ClusterStatePort     = 3780 // connections
	ClusterGroup         = "ff02::6e67"
	// ClusterDevice is the start of the names of the VLANs on the cable, one for
	// each interface that the other member can have.
	ClusterDevice = "ngc"
)

// ClusterNet4 and ClusterNet6 are the networks on the cable.
var (
	ClusterNet4 = netip.MustParsePrefix("169.254.77.0/30")
	ClusterNet6 = netip.MustParsePrefix("fd6e:6766:77::/64")
)

// Cluster returns the settings of the cluster.
func Cluster(c Config) api.Cluster {
	if c.Cluster == nil {
		return api.Cluster{}
	}
	return *c.Cluster
}

// Clustered reports whether c is for a cluster.
func Clustered(c Config) bool { return len(List(Cluster(c).Members)) > 0 }

// ClusterOwner is the index of the member that serves an interface while all
// members work.
func ClusterOwner(c Config, iface string) int {
	return max(0, slices.IndexFunc(List(Cluster(c).Members), func(m api.ClusterMember) bool {
		return slices.Contains(List(m.Interfaces), iface)
	}))
}

// ClusterAddressOwner is the same for one address of an interface.
func ClusterAddressOwner(c Config, iface, address string) int {
	i := slices.IndexFunc(List(Cluster(c).Members), func(m api.ClusterMember) bool {
		return slices.Contains(List(m.Addresses), address)
	})
	if i >= 0 {
		return i
	}
	return ClusterOwner(c, iface)
}

// ClusterFailback reports whether members take their work back.
func ClusterFailback(c Config) bool {
	x := Cluster(c)
	if x.Failback != nil {
		return *x.Failback
	}
	return slices.ContainsFunc(List(x.Members), func(m api.ClusterMember) bool {
		return len(List(m.Interfaces)) > 0 || len(List(m.Addresses)) > 0
	})
}

// secondMember checks that a member gets only work that can be apart from the
// rest.
func (v *checker) secondMember(m api.ClusterMember) {
	first := List(Cluster(v.c).Members)[0].Name
	if work := append(slices.Clone(List(m.Interfaces)), List(m.Addresses)...); len(work) > 0 &&
		slices.ContainsFunc(RoutingTables(v.c), RoutingIn.Dynamic) {
		v.add(at("cluster", "members", m.Name), "With a routing protocol, one member does all the work. Take %s away from %s", strings.Join(work, ", "), m.Name)
	}
	vrfOf := VrfOf(v.c)
	for _, i := range v.c.Interfaces {
		owned := slices.Contains(List(m.Interfaces), i.Name)
		field := "interfaces"
		if !owned && slices.ContainsFunc(List(i.Addresses), func(a string) bool { return slices.Contains(List(m.Addresses), a) }) {
			owned, field = true, "addresses"
		}
		switch {
		case owned && vrfOf[i.Name] != "":
			v.add(at("cluster", "members", m.Name, field), "%s is in the VRF %s. All VRFs belong to %s", i.Name, vrfOf[i.Name], first)
		case owned && i.Type == api.InterfaceTypeTailscale:
			v.add(at("cluster", "members", m.Name, field), "%s is for Tailscale, which belongs to %s", i.Name, first)
		}
	}
}

func (v *checker) cluster() {
	if v.c.Cluster == nil {
		return
	}
	c := *v.c.Cluster
	members := List(c.Members)
	if len(members) == 0 {
		if Str(c.Link) != "" || Str(c.Secret) != "" || c.Failback != nil {
			v.add(at("cluster"), "Make a cluster with the cluster create command or in the web interface")
		}
		return
	}
	if len(Str(c.Secret)) < 20 {
		v.add(at("cluster", "secret"), "Make a cluster with the cluster create command, which fills this in")
	}
	link := Str(c.Link)
	i := slices.IndexFunc(v.c.Interfaces, func(i api.Interface) bool { return i.Name == link })
	switch {
	case link == "" || i < 0:
		v.add(at("cluster", "link"), "Choose the network port with the cable to the other member")
	default:
		l := v.c.Interfaces[i]
		if l.Type != api.InterfaceTypeEthernet {
			v.add(at("cluster", "link"), "%s is not a network port", link)
		}
		if l.Mode != api.InterfaceModeNone {
			v.add(at("cluster", "link"), "Set the mode of %s to none. The cluster gives it an address", link)
		}
		for _, z := range v.c.Zones {
			if slices.Contains(z.Interfaces, link) {
				v.add(at("cluster", "link"), "Take %s out of the zone %s. Only the cluster may use it", link, z.Name)
			}
		}
		for _, o := range v.c.Interfaces {
			if Str(o.Parent) == link || slices.Contains(List(o.Members), link) {
				v.add(at("cluster", "link"), "%s uses %s. Only the cluster may use it", o.Name, link)
			}
		}
	}
	if len(members) > 2 {
		v.add(at("cluster", "members"), "A cluster has two firewalls at most")
	}
	names, seen, taken := map[string]bool{}, map[string]string{}, map[string]string{}
	interfaces, addresses := map[string]bool{}, map[string]bool{}
	for _, i := range v.c.Interfaces {
		interfaces[i.Name] = true
		for _, a := range List(i.Addresses) {
			addresses[a] = true
		}
	}
	for _, m := range members {
		p := func(f string) []string { return at("cluster", "members", m.Name, f) }
		if names[m.Name] || !nameRE.MatchString(m.Name) {
			v.add(at("cluster", "members", m.Name), "Give each member its own name. %s", nameRule)
		}
		names[m.Name] = true
		if k := Str(m.Key); !fingerprintRE.MatchString(k) {
			v.add(p("key"), "Add members with a code, not by hand")
		} else if seen[k] != "" {
			v.add(p("key"), "%s has the same key", seen[k])
		} else {
			seen[k] = m.Name
		}
		for f, l := range map[string][]string{"interfaces": List(m.Interfaces), "addresses": List(m.Addresses)} {
			known := interfaces
			if f == "addresses" {
				known = addresses
			}
			for _, x := range l {
				switch {
				case !known[x] && f == "addresses":
					v.add(p(f), "No interface has the address %s. Add it to one first, with its prefix length", x)
				case !known[x] || x == link:
					v.add(p(f), "%q is not an interface that a member can serve", x)
				case taken[x] != "":
					v.add(p(f), "%s already has %s", taken[x], x)
				}
				taken[x] = m.Name
			}
		}
	}
	if len(members) > 1 {
		v.secondMember(members[1])
		if len(SdwanLines(v.c)) > 0 {
			// Only one member has a line, and the other would take it for down.
			v.add(at("sdwan", "lines"), "SD-WAN does not work in a cluster yet. Remove the lines, or the second member")
		}
		for _, i := range v.c.Interfaces {
			if i.Type == api.InterfaceTypeMobile {
				// Both members would go online with their own modem.
				v.add(at("interfaces", i.Name, "type"), "A mobile connection does not work in a cluster yet. Remove it, or the second member")
			}
		}
	}
	if IsServer(v.c) && CentralServerPort(v.c) == ClusterSyncPort {
		v.add(at("central", "port"), "Port %d is for the cluster", ClusterSyncPort)
	}
	for _, s := range Items(v.c.PublishedServices) {
		if s.Port == ClusterSyncPort {
			v.add(at("publishedServices", s.Name, "port"), "Port %d is for the cluster", ClusterSyncPort)
		}
	}
}
