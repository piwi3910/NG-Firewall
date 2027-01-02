package model

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

var loginRE = regexp.MustCompile(`^[A-Za-z0-9._@$\\-]{1,64}$`)

// Bastion returns the settings of the SSH bastion with every default filled in,
// and whether it runs.
func Bastion(c Config) (api.Bastion, bool) {
	var b api.Bastion
	if c.Bastion != nil {
		b = *c.Bastion
	}
	for p, v := range map[**int]int{&b.Port: 2222, &b.RecordingDays: 90, &b.IdleMinutes: 0} {
		if *p == nil {
			*p = &v
		}
	}
	return b, Bool(b.Enabled)
}

// SSHServers lists the servers behind the bastion.
func SSHServers(c Config) []api.SshServer {
	if c.SshServers == nil {
		return nil
	}
	return *c.SshServers
}

// SSHKeys lists the public keys of a user that are not turned off.
func SSHKeys(u api.User) []api.SshKey {
	return on(List(u.SshKeys), func(k api.SshKey) *bool { return k.Disabled })
}

// PublicKey reads a public key as it is in an authorized_keys file, and
// returns nothing if it is not one.
func PublicKey(s string) ssh.PublicKey {
	k, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil || len(options) > 0 || len(rest) > 0 {
		return nil
	}
	return k
}

// KeyLine writes a public key as it is in an authorized_keys file.
func KeyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func (v *checker) publicKey(s string, path []string) {
	if strings.Contains(s, "PRIVATE KEY") {
		v.add(path, "This is a private key, which nobody else should see. Enter the public key, from the file that ends in .pub")
	} else if PublicKey(s) == nil {
		v.add(path, "This is not a public key on one line, such as ssh-ed25519 AAAA...")
	}
}

func (v *checker) bastion() {
	c := v.c
	for _, u := range c.Users {
		var seen []string
		for _, k := range List(u.SshKeys) {
			if !userRE.MatchString(k.Name) || slices.Contains(seen, k.Name) {
				v.add(at("users", u.Name, "sshKeys", k.Name), "Give each key its own name, of letters, digits, dots and dashes")
			}
			seen = append(seen, k.Name)
			v.publicKey(k.Key, at("users", u.Name, "sshKeys", k.Name, "key"))
		}
	}
	zones := byName(c.Zones, func(z api.Zone) string { return z.Name })
	addrs := byName(c.Addresses, func(a api.Address) string { return a.Name })
	b, on := Bastion(c)
	refs(v, zones, "zone", List(b.From), at("bastion", "from"))
	refs(v, addrs, "address object", List(b.Sources), at("bastion", "sources"))
	if on && len(List(b.From)) == 0 {
		v.add(at("bastion", "from"), "Choose the zones that may connect to the bastion")
	}
	if *b.Port < 1024 || *b.Port > 65535 || *b.Port >= 20000 && *b.Port <= lastOwnPort {
		v.add(at("bastion", "port"), "Use a port from 1024 to 65535. The firewall needs 20000 to 28019 itself")
	}
	for _, s := range Published(c) {
		if on && s.Port == *b.Port && slices.ContainsFunc(s.From, func(z string) bool { return slices.Contains(List(b.From), z) }) {
			v.add(at("bastion", "port"), "%s uses this port", serviceNamed(s))
		}
	}
	if *b.IdleMinutes < 0 || *b.IdleMinutes > 10080 {
		v.add(at("bastion", "idleMinutes"), "Use 1 to 10080 minutes")
	}
	if *b.RecordingDays < 1 || *b.RecordingDays > 3650 {
		v.add(at("bastion", "recordingDays"), "Use 1 to 3650 days")
	}
	people := byName(c.Users, func(u api.User) string { return u.Name })
	for _, g := range c.Groups {
		people[g.Name] = api.User{}
	}
	keys(v, "sshServers", SSHServers(c), func(s api.SshServer) string { return s.Name }, nameRE, nameRule)
	for _, s := range SSHServers(c) {
		p := func(f string) []string { return at("sshServers", s.Name, f) }
		if ip, err := netip.ParseAddr(s.Address); err != nil && !HostName(s.Address) || err == nil && ip.Zone() != "" {
			v.add(p("address"), "Enter the name or IP address of the server")
		}
		if n := s.Port; n != nil && (*n < 1 || *n > 65535) {
			v.add(p("port"), "The port must be between 1 and 65535")
		}
		if l := Str(s.Login); l != "" && !loginRE.MatchString(l) {
			v.add(p("login"), "%q is not the name of an account", l)
		}
		refs(v, people, "user or group", List(s.Users), p("users"))
		if k := Str(s.HostKey); k != "" {
			v.publicKey(k, p("hostKey"))
		}
		if Bool(s.Certificate) && Str(s.Password) != "" {
			v.add(p("certificate"), "Use a certificate or a password, not both")
		}
		if Bool(s.PortalFiles) && !Bool(s.Portal) {
			v.add(p("portalFiles"), "Files are only on the SSL VPN portal, so offer the server there as well")
		}
		if Bool(s.Approval) && Bool(s.Tunnel) {
			v.add(p("tunnel"), "SSH programs don't show that a tunnel waits for approval. Choose one of the two")
		}
		if Bool(s.Record) && Bool(s.Tunnel) {
			v.add(p("tunnel"), "What happens in a tunnel cannot be recorded. Choose one of the two")
		}
	}
}
