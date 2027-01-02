package model

import (
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
)

// CentralPort is where a central management server answers by default.
const CentralPort = 8444

var fingerprintRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// Central returns the settings of central management.
func Central(c Config) api.Central {
	if c.Central == nil {
		return api.Central{}
	}
	return *c.Central
}

// IsServer reports whether c manages other firewalls.
func IsServer(c Config) bool {
	r := Central(c).Role
	return r != nil && *r == api.CentralRoleServer
}

// IsClient reports whether a server manages c.
func IsClient(c Config) bool {
	r := Central(c).Role
	return r != nil && *r == api.CentralRoleClient
}

// SharedConfigs lists the configurations for several firewalls.
func SharedConfigs(c Config) []api.SharedConfig { return List(Central(c).Shared) }

// CentralServerPort is where a server answers.
func CentralServerPort(c Config) int {
	if p := Central(c).Port; p != nil {
		return *p
	}
	return CentralPort
}

// CentralAddress adds the default port to an address, or returns nothing.
func CentralAddress(s string) string {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.Trim(s, "[]"), strconv.Itoa(CentralPort)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return ""
	}
	if net.ParseIP(host) == nil && !HostName(host) {
		return ""
	}
	return net.JoinHostPort(host, port)
}

func (v *checker) central() {
	c := Central(v.c)
	for _, a := range List(c.Addresses) {
		if CentralAddress(a) == "" {
			v.add(at("central", "addresses"), "%q is not an address, such as central.example.com or 203.0.113.5:8444", a)
		}
	}
	if c.Port != nil && (*c.Port < 1 || *c.Port > 65535) {
		v.add(at("central", "port"), "Use a port from 1 to 65535")
	}
	if c.Role != nil {
		switch *c.Role {
		case api.CentralRoleServer:
			if len(List(c.Addresses)) == 0 {
				v.add(at("central", "addresses"), "Enter where the other firewalls reach this one")
			}
			if c.Port != nil && slices.Contains([]int{22, 53, 80, 443}, *c.Port) {
				v.add(at("central", "port"), "Port %d is for another service of the firewall", *c.Port)
			}
			if p := CentralServerPort(v.c); p >= proxyPortBase && p <= ChallengePort {
				v.add(at("central", "port"), "The firewall needs the ports %d to %d itself", proxyPortBase, ChallengePort)
			}
			if b, on := Bastion(v.c); on && Int(b.Port) == CentralServerPort(v.c) {
				v.add(at("central", "port"), "The SSH bastion has the same port")
			}
			for _, s := range Items(v.c.PublishedServices) {
				if s.Port == CentralServerPort(v.c) {
					v.add(at("central", "port"), "%s has the same port", serviceNamed(s))
				}
			}
		case api.CentralRoleClient:
			if len(List(c.Addresses)) == 0 || Str(c.Name) == "" || !fingerprintRE.MatchString(Str(c.ServerKey)) {
				v.add(at("central", "role"), "Join a server with a code from it. That fills in the address, name and key")
			}
		default:
			v.add(at("central", "role"), "%q is not a role", *c.Role)
		}
	}
	if r := c.ServerRole; r != nil && RightsOf((*api.Role)(r)) == 0 {
		v.add(at("central", "serverRole"), "%q is not a role", *r)
	}
	firewalls := map[string]api.ManagedFirewall{}
	seen := map[string]string{}
	for _, f := range List(c.Firewalls) {
		p := func(x ...string) []string { return append(at("central", "firewalls", f.Name), x...) }
		if _, dup := firewalls[f.Name]; dup || !nameRE.MatchString(f.Name) {
			v.add(p(), "Give each firewall its own name. %s", nameRule)
		}
		firewalls[f.Name] = f
		k := Str(f.Key)
		if !fingerprintRE.MatchString(k) {
			v.add(p("key"), "Add firewalls with a code, not by hand")
		} else if other := seen[k]; other != "" {
			v.add(p("key"), "%s has the same key", other)
		}
		seen[k] = f.Name
	}
	names := map[string]bool{}
	for _, s := range List(c.Shared) {
		p := func(x ...string) []string { return append(at("central", "shared", s.Name), x...) }
		if names[s.Name] || !nameRE.MatchString(s.Name) {
			v.add(p(), "Give each shared configuration its own name. %s", nameRule)
		}
		names[s.Name] = true
		refs(v, firewalls, "firewall", List(s.Firewalls), p("firewalls"))
		if o := s.OnConflict; o != nil && *o != api.SharedConfigOnConflictCentral && *o != api.SharedConfigOnConflictLocal {
			v.add(p("onConflict"), "Use central or local")
		}
		if s.Config == nil {
			continue
		}
		// Names of zones and other things may exist only on the firewalls, so
		// they judge the rest. Entries that cannot be told apart are caught here.
		for _, d := range doubles(toMap(*s.Config)) {
			v.add(p(append([]string{"config"}, d...)...), "Give each entry its own name")
		}
	}
}

// centralAccess reports whether changes to central management need the right to
// manage: all but the contents of shared configurations, and of those the
// parts about access.
func centralAccess(path []string) bool {
	if path[0] != "central" {
		return false
	}
	return len(path) < 5 || path[1] != "shared" || path[3] != "config" || accessPath(path[4:])
}

// AccessParts are the parts of the configuration that say who may do what.
var AccessParts = []string{"users", "groups", "signIn", "api", "bastion", "sshServers", "portal", "portalApps", "radiusServers", "cluster", "assistant", "backups", "workloadBackup"}

// RadiusAccess are the settings of the part radius that do so too.
var RadiusAccess = []string{"use", "servers"}

// accessPath reports whether a setting says who may do what. Which remote RADIUS servers
// are the default does, because sign-in services can follow it. The rest of the RADIUS
// server is only about joining networks.
func accessPath(path []string) bool {
	return slices.Contains(AccessParts, path[0]) || path[0] == "radius" && len(path) > 1 && slices.Contains(RadiusAccess, path[1])
}

// doubles finds entries without a name or with one that is used before.
func doubles(t map[string]any) [][]string {
	var out [][]string
	for _, n := range schema.Root.Children {
		if n.Kind != schema.Collection {
			continue
		}
		seen := map[string]bool{"": true}
		for _, e := range entries(n, t[n.JSON]) {
			if seen[e.key] {
				out = append(out, []string{n.JSON, e.key})
			}
			seen[e.key] = true
		}
	}
	return out
}
