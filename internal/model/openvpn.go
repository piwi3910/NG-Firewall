package model

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// OpenvpnServer is the name in the certificate of our OpenVPN servers. Clients
// check it, and it stays the same when the public address changes.
const OpenvpnServer = "openvpn.ngfw.internal"

// OpenvpnPort is the usual port of OpenVPN.
const OpenvpnPort = 1194

const staticKey = "OpenVPN Static key V1"

// Openvpn returns the OpenVPN settings of i, never nil.
func Openvpn(i api.Interface) api.OpenvpnSettings {
	if i.Openvpn == nil {
		return api.OpenvpnSettings{}
	}
	return *i.Openvpn
}

// OpenvpnServes reports whether i is an OpenVPN server. Otherwise it is a client,
// or no OpenVPN at all.
func OpenvpnServes(i api.Interface) bool {
	r := Openvpn(i).Role
	return i.Type == api.InterfaceTypeOpenvpn && (r == nil || *r != api.OpenvpnSettingsRoleClient)
}

// OpenvpnClientOf reports whether i connects to an OpenVPN server elsewhere.
func OpenvpnClientOf(i api.Interface) bool {
	return i.Type == api.InterfaceTypeOpenvpn && !OpenvpnServes(i)
}

// OpenvpnClients returns the clients of the server i.
func OpenvpnClients(i api.Interface) []api.OpenvpnClient { return List(Openvpn(i).Clients) }

// OpenvpnTCP reports whether the tunnel runs over TCP.
func OpenvpnTCP(s api.OpenvpnSettings) bool {
	return s.Protocol != nil && *s.Protocol == api.OpenvpnSettingsProtocolTcp
}

// OpenvpnListens is the port of a server.
func OpenvpnListens(s api.OpenvpnSettings) int {
	if s.Port == nil {
		return OpenvpnPort
	}
	return *s.Port
}

// OpenvpnPassword reports whether cl has to enter a password.
func OpenvpnPassword(s api.OpenvpnSettings, cl api.OpenvpnClient) bool {
	return Str(cl.User) != "" && (s.SignIn == nil || *s.SignIn != api.OpenvpnSettingsSignInCertificate)
}

// NewOpenvpnKey makes the key that server and clients share.
func NewOpenvpnKey() string {
	b := make([]byte, 256)
	_, _ = rand.Read(b)
	var s strings.Builder
	s.WriteString("-----BEGIN " + staticKey + "-----\n")
	for l := range slices.Chunk(b, 16) {
		s.WriteString(hex.EncodeToString(l) + "\n")
	}
	s.WriteString("-----END " + staticKey + "-----\n")
	return s.String()
}

// NewOpenvpnCertificateName makes the name for the certificate of a client. Two
// files never get the same one, so an old file of a client is worth nothing.
func NewOpenvpnCertificateName(client string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return client + "-" + hex.EncodeToString(b)
}

// OpenvpnSharedKey checks a shared key and writes it in the only form that goes
// into files. Everything around the key itself is left out.
func OpenvpnSharedKey(s string, v2 bool) (string, error) {
	if v2 {
		const name = "OpenVPN tls-crypt-v2 client key"
		p := pemBlocks(s)
		if len(p) != 1 || p[0].Type != name {
			return "", fmt.Errorf("this is not a key for tls-crypt-v2. It starts with -----BEGIN %s-----", name)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: name, Bytes: p[0].Bytes})), nil
	}
	_, rest, ok := strings.Cut(s, "-----BEGIN "+staticKey+"-----")
	body, _, closed := strings.Cut(rest, "-----END "+staticKey+"-----")
	b, err := hex.DecodeString(strings.Join(strings.Fields(body), ""))
	if !ok || !closed || err != nil || len(b) != 256 {
		return "", fmt.Errorf("this is not a shared key of OpenVPN. It starts with -----BEGIN %s-----", staticKey)
	}
	out := "-----BEGIN " + staticKey + "-----\n"
	for l := range slices.Chunk(b, 16) {
		out += hex.EncodeToString(l) + "\n"
	}
	return out + "-----END " + staticKey + "-----\n", nil
}

func pemBlocks(s string) []*pem.Block {
	var out []*pem.Block
	for p, rest := pem.Decode([]byte(s)); p != nil; p, rest = pem.Decode(rest) {
		out = append(out, p)
	}
	return out
}

// OpenvpnCertificates reads certificates and writes them again without anything
// else that stood in the text, so it is safe in a file of another program.
func OpenvpnCertificates(s string) (string, error) {
	var out strings.Builder
	for _, p := range pemBlocks(s) {
		if p.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(p.Bytes); err != nil {
			return "", fmt.Errorf("this certificate cannot be read: %w", err)
		}
		out.Write(pem.EncodeToMemory(&pem.Block{Type: p.Type, Bytes: p.Bytes}))
	}
	if out.Len() == 0 {
		return "", fmt.Errorf("enter a certificate as PEM text. It starts with -----BEGIN CERTIFICATE-----")
	}
	return out.String(), nil
}

// OpenvpnPrivateKey does the same for a private key.
func OpenvpnPrivateKey(s string) (string, error) {
	for _, p := range pemBlocks(s) {
		if !strings.HasSuffix(p.Type, "PRIVATE KEY") {
			continue
		}
		if strings.Contains(p.Type, "ENCRYPTED") || p.Headers["DEK-Info"] != "" {
			return "", fmt.Errorf("this key has a password. Remove it first, for example with: openssl pkey -in client.key")
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: p.Type, Bytes: p.Bytes})), nil
	}
	return "", fmt.Errorf("enter the private key as PEM text. It starts with -----BEGIN PRIVATE KEY-----")
}

func (v *checker) openvpn(i api.Interface, udp map[int]string, tcp map[int]string, route func(netip.Prefix, api.Interface, []string)) {
	s := Openvpn(i)
	at := func(f ...string) []string { return append([]string{"interfaces", i.Name, "openvpn"}, f...) }
	serves := OpenvpnServes(i)
	// What belongs to the other role would only be confusing.
	for f, x := range map[string]struct{ has, forServer bool }{
		"port": {s.Port != nil, true}, "publicAddress": {Str(s.PublicAddress) != "", true}, "signIn": {s.SignIn != nil, true},
		"clientNetworks": {len(List(s.ClientNetworks)) > 0, true}, "clientDns": {len(List(s.ClientDns)) > 0, true}, "clients": {len(List(s.Clients)) > 0, true},
		"servers": {len(List(s.Servers)) > 0, false}, "remoteNetworks": {len(List(s.RemoteNetworks)) > 0, false},
		"username": {Str(s.Username) != "", false}, "password": {Str(s.Password) != "", false}, "authority": {Str(s.Authority) != "", false},
		"certificate": {Str(s.Certificate) != "", false}, "privateKey": {Str(s.PrivateKey) != "", false}, "serverName": {Str(s.ServerName) != "", false},
		"anyCertificate": {Bool(s.AnyCertificate), false}, "keyProtection": {s.KeyProtection != nil, false}, "keyDirection": {s.KeyDirection != nil, false},
		"ciphers": {len(List(s.Ciphers)) > 0, false}, "digest": {s.Digest != nil, false}, "framing": {Bool(s.Framing), false},
	} {
		if x.has && x.forServer != serves {
			v.add(at(f), "This has no use with the role %s", map[bool]string{true: "server", false: "client"}[serves])
		}
	}
	if serves {
		v.openvpnServer(i, s, at, udp, tcp, route)
	} else {
		v.openvpnClient(i, s, at, route)
	}
}

// openvpnNetworks are the networks of a server, where clients get addresses.
func openvpnNetworks(i api.Interface) (four, six []netip.Prefix) {
	for _, a := range List(i.Addresses) {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			four = append(four, p)
		} else if err == nil {
			six = append(six, p)
		}
	}
	return four, six
}

func (v *checker) openvpnServer(i api.Interface, s api.OpenvpnSettings, at func(...string) []string, udp, tcp map[int]string, route func(netip.Prefix, api.Interface, []string)) {
	four, six := openvpnNetworks(i)
	switch {
	case len(four) != 1 || len(six) > 1:
		v.add([]string{"interfaces", i.Name, "addresses"}, "Give it one IPv4 address, such as 10.10.0.1/24, and at most one for IPv6. Clients get theirs from the same network")
	case four[0].Bits() < 16 || four[0].Bits() > 29:
		v.add([]string{"interfaces", i.Name, "addresses"}, "The network needs a size from /16 to /29, such as 10.10.0.1/24")
	case len(six) == 1 && (six[0].Bits() < 64 || six[0].Bits() > 112):
		v.add([]string{"interfaces", i.Name, "addresses"}, "The IPv6 network needs a size from /64 to /112, such as fd00:10::1/64")
	}
	ports, kind := udp, "udp"
	if OpenvpnTCP(s) {
		ports, kind = tcp, "tcp"
	}
	if n := OpenvpnListens(s); n < 1 || n > 65535 {
		v.add(at("port"), "The port must be between 1 and 65535")
	} else if other, dup := ports[n]; dup {
		v.add(at("port"), "Port %d (%s) is already used by %s", n, kind, other)
	} else {
		if by := v.occupied443(); kind == "tcp" && n == 443 && by != "" {
			v.add(at("port"), "Port 443 (tcp) is already used by %s", by)
		}
		ports[n] = i.Name
	}
	if a := Str(s.PublicAddress); a != "" && !HostOrAddress(a) {
		v.add(at("publicAddress"), "%q is not a name or address", a)
	}
	if _, err := OpenvpnSharedKey(Str(s.SharedKey), false); err != nil {
		v.add(at("sharedKey"), "%v. Leave it empty to get a new one", err)
	}
	v.networks(List(s.ClientNetworks), at("clientNetworks"))
	v.servers(List(s.ClientDns), at("clientDns"))
	names, certificates, taken := map[string]bool{}, map[string]bool{}, map[netip.Addr]string{}
	for _, c := range OpenvpnClients(i) {
		p := func(f ...string) []string { return at(append([]string{"clients", c.Name}, f...)...) }
		if !nameRE.MatchString(c.Name) {
			v.add(p(), "%q is not a valid name. %s", c.Name, nameRule)
		}
		if names[c.Name] {
			v.add(p(), "%q is used twice", c.Name)
		}
		names[c.Name] = true
		if cert := Str(c.Certificate); cert == "" || len(cert) > 64 || strings.Trim(cert, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" {
			v.add(p("certificate"), "This client has no file yet. Delete it and add it with vpn-client %s %s", i.Name, c.Name)
		} else if certificates[cert] {
			v.add(p("certificate"), "Another client has the same certificate")
		}
		certificates[Str(c.Certificate)] = true
		v.vpnUser(c.User, p("user"))
		v.end(c.Expires, p("expires"))
		n4 := 0
		for _, x := range List(c.Addresses) {
			a, err := netip.ParseAddr(x)
			in := slices.ContainsFunc(slices.Concat(four, six), func(n netip.Prefix) bool { return err == nil && n.Contains(a) })
			own := slices.ContainsFunc(slices.Concat(four, six), func(n netip.Prefix) bool { return n.Addr() == a })
			switch {
			case !in:
				v.add(p("addresses"), "%s is not in the network of %s", x, i.Name)
			case own:
				v.add(p("addresses"), "%s is the address of this firewall", x)
			case taken[a] != "":
				v.add(p("addresses"), "%s already belongs to %s", x, taken[a])
			case a.Is4() && (a == four[0].Masked().Addr() || !four[0].Contains(a.Next())):
				v.add(p("addresses"), "%s cannot be used by a device", x)
			}
			if err == nil {
				taken[a] = c.Name
				if a.Is4() {
					n4++
				}
			}
		}
		if n4 != 1 || len(List(c.Addresses)) > 2 {
			v.add(p("addresses"), "Each client needs one IPv4 address in the network of %s, and at most one for IPv6", i.Name)
		}
		for _, n := range v.networks(List(c.Networks), p("networks")) {
			if n.Bits() == 0 {
				v.add(p("networks"), "A client cannot have all networks behind it")
				continue
			}
			route(n, i, p("networks"))
		}
	}
}

func (v *checker) openvpnClient(i api.Interface, s api.OpenvpnSettings, at func(...string) []string, route func(netip.Prefix, api.Interface, []string)) {
	if i.Mode != api.InterfaceModeNone || len(List(i.Addresses)) > 0 {
		v.add([]string{"interfaces", i.Name, "mode"}, "Set the mode to none. The OpenVPN server assigns the address")
	}
	if len(List(s.Servers)) == 0 {
		v.add(at("servers"), "Enter where to connect to, such as vpn.example.com:1194")
	}
	if len(List(s.Servers)) > 64 {
		v.add(at("servers"), "Use up to 64 servers")
	}
	for _, x := range List(s.Servers) {
		if _, _, err := Endpoint(x); err != nil {
			v.add(at("servers"), "%v", err)
		}
	}
	for _, n := range v.networks(List(s.RemoteNetworks), at("remoteNetworks")) {
		if n.Bits() == 0 {
			v.add(at("remoteNetworks"), "To send internet traffic through the tunnel, use a policy with this interface as the way out")
			continue
		}
		route(n, i, at("remoteNetworks"))
	}
	if _, err := OpenvpnCertificates(Str(s.Authority)); err != nil {
		v.add(at("authority"), "%v", err)
	}
	cert, key := Str(s.Certificate), Str(s.PrivateKey)
	switch {
	case cert != "" || key != "":
		c, cerr := OpenvpnCertificates(cert)
		if cerr != nil {
			v.add(at("certificate"), "%v", cerr)
		}
		k, kerr := OpenvpnPrivateKey(key)
		if kerr != nil {
			v.add(at("privateKey"), "%v", kerr)
		}
		if cerr == nil && kerr == nil {
			if _, err := tls.X509KeyPair([]byte(c), []byte(k)); err != nil {
				v.add(at("privateKey"), "The private key does not belong to the certificate")
			}
		}
	case Str(s.Username) == "":
		v.add(at("username"), "Enter the user name for the server, or a certificate with its private key")
	}
	for f, x := range map[string]string{"username": Str(s.Username), "password": Str(s.Password)} {
		if len(x) > 1024 || strings.ContainsFunc(x, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			v.add(at(f), "Use up to 1024 characters on one line")
		}
	}
	if (Str(s.Username) == "") != (Str(s.Password) == "") {
		v.add(at("password"), "A user name and a password belong together")
	}
	if n := Str(s.ServerName); len(n) > 64 || strings.ContainsFunc(n, func(r rune) bool { return r < ' ' || r > '~' || strings.ContainsRune(`"'\`, r) }) {
		v.add(at("serverName"), "Enter the name as it stands in the certificate, up to 64 characters and without quotes")
	}
	kind := OpenvpnProtection(s)
	// Without it, a shared key does nothing. One is there when this was a server before.
	if kind == api.OpenvpnSettingsKeyProtectionOff {
		return
	}
	if _, err := OpenvpnSharedKey(Str(s.SharedKey), kind == api.OpenvpnSettingsKeyProtectionTlsCryptV2); err != nil {
		v.add(at("sharedKey"), "%v", err)
	}
	if s.KeyDirection != nil && kind != api.OpenvpnSettingsKeyProtectionTlsAuth {
		v.add(at("keyDirection"), "Only tls-auth has a direction")
	}
}

// OpenvpnProtection is how a client uses the shared key.
func OpenvpnProtection(s api.OpenvpnSettings) api.OpenvpnSettingsKeyProtection {
	if s.KeyProtection == nil {
		return api.OpenvpnSettingsKeyProtectionOff
	}
	return *s.KeyProtection
}
