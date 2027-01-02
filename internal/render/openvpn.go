package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
)

// OpenvpnUnit is the service for the tunnel with the given interface name.
func OpenvpnUnit(name string) string { return "kvguard-openvpn@" + name + ".service" }

// OpenvpnFile is the configuration for the tunnel with the given interface name.
func OpenvpnFile(name string) string { return GeneratedDir + "/openvpn-" + name + ".conf" }

// OpenvpnControl is the socket where the service of the interface takes questions.
func OpenvpnControl(name string) string { return "/run/kvguard-openvpn-" + name + "/control" }

func openvpn(r *Rendered, c model.Config, _ objects.Contents) {
	for _, i := range c.Interfaces {
		if i.Type != api.InterfaceTypeOpenvpn || model.InterfaceOff(c, i.Name) {
			continue
		}
		content := openvpnClient(c, i)
		if model.OpenvpnServes(i) {
			content = openvpnServer(c, i)
		}
		f := OpenvpnFile(i.Name)
		r.Files[f] = File{Content: content, Mode: 0o600}
		r.Units = append(r.Units, Unit{Name: OpenvpnUnit(i.Name), Files: []string{f}, Interface: i.Name})
	}
}

// openvpnCommon is the same for both roles. The addresses and routes are ours, so
// OpenVPN sets none. It never runs a program.
func openvpnCommon(p func(string, ...any), c model.Config, i api.Interface) {
	p("dev %s\ndev-type tun\ntopology subnet\ntun-mtu %d", i.Name, TunnelMTU(c, i))
	p("ifconfig-noexec\nroute-noexec\nscript-security 0\nallow-compression no")
	p("persist-key\npersist-tun\ntls-version-min 1.2\nverb 3\nmute 20\nsuppress-timestamps")
}

const openvpnCiphers = "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"

// OpenvpnDNS lists the DNS servers for clients of the server i.
func OpenvpnDNS(c model.Config, i api.Interface) []string {
	dns := model.List(model.Openvpn(i).ClientDns)
	if len(dns) > 0 || !slices.Contains(AccessPorts(c, api.ZoneAccessDns), i.Name) {
		return dns
	}
	var own []string
	for _, a := range model.List(i.Addresses) {
		if p, err := netip.ParsePrefix(a); err == nil {
			own = append(own, p.Addr().String())
		}
	}
	return own
}

// openvpnServer writes the file of a server. The engine adds the certificates.
// Who may connect is not in it: kvguardd decides that for each connection.
func openvpnServer(c model.Config, i api.Interface) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	s := model.Openvpn(i)
	b.WriteString(header)
	openvpnCommon(p, c, i)
	p("mode server\ntls-server\ndh none\nport %d", model.OpenvpnListens(s))
	if model.OpenvpnTCP(s) {
		p("proto tcp6-server")
	} else {
		// From whichever of our addresses a client uses, the answer comes from the same one.
		p("proto udp6\nmultihome\nexplicit-exit-notify 1")
	}
	p("keepalive 10 60\ndata-ciphers %s", openvpnCiphers)
	p("verify-client-cert require\nremote-cert-tls client\nmanagement-client-auth\nauth-user-pass-optional")
	if s.SignIn == nil || *s.SignIn != api.OpenvpnSettingsSignInCertificate {
		// Instead of the password, which could need a new code each hour.
		p("auth-gen-token 0 external-auth")
	}
	p(`push "topology subnet"`)
	six := false
	for _, a := range model.List(i.Addresses) {
		n, err := netip.ParsePrefix(a)
		switch {
		case err != nil:
		case n.Addr().Is4():
			p("ifconfig %s %s\npush \"route-gateway %s\"", n.Addr(), netmask(n), n.Addr())
		default:
			six = true
			p("ifconfig-ipv6 %s %s", n, n.Addr().Next())
		}
	}
	dns := OpenvpnDNS(c, i)
	for _, d := range dns {
		p(`push "dhcp-option DNS %s"`, d)
	}
	networks := slices.Clone(model.List(s.ClientNetworks))
	switch {
	case len(networks) == 0 && six:
		p(`push "redirect-gateway def1 ipv6"`)
	case len(networks) == 0:
		// Otherwise IPv6 would silently go around the tunnel.
		p("push \"redirect-gateway def1\"\npush \"ifconfig-ipv6 fd15:53b6:dead::2/64 fd15:53b6:dead::1\"\npush \"redirect-gateway ipv6\"\npush \"block-ipv6\"\nblock-ipv6")
	default:
		for _, d := range dns { // they must be reachable through the tunnel too
			if a, err := netip.ParseAddr(d); err == nil {
				networks = append(networks, netip.PrefixFrom(a, a.BitLen()).String())
			}
		}
	}
	for _, x := range networks {
		n, err := netip.ParsePrefix(x)
		if err != nil || slices.ContainsFunc(model.List(i.Addresses), func(a string) bool {
			own, err := netip.ParsePrefix(a)
			return err == nil && own.Masked().Bits() <= n.Bits() && own.Contains(n.Addr())
		}) {
			continue // the network of the tunnel itself is there already
		}
		switch {
		case n.Addr().Is4():
			p(`push "route %s %s"`, n.Addr(), netmask(n))
		case six:
			p(`push "route-ipv6 %s"`, n)
		}
	}
	if k, err := model.OpenvpnSharedKey(model.Str(s.SharedKey), false); err == nil {
		p("<tls-crypt>\n%s</tls-crypt>", k)
	}
	return b.String()
}

func openvpnClient(c model.Config, i api.Interface) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	s := model.Openvpn(i)
	b.WriteString(header)
	openvpnCommon(p, c, i)
	p("client\nnobind\nresolv-retry infinite\nconnect-retry 5 60\nserver-poll-timeout 20\nauth-retry nointeract")
	if model.OpenvpnTCP(s) {
		p("proto tcp-client")
	} else {
		p("proto udp\nexplicit-exit-notify 1")
	}
	for _, x := range model.List(s.Servers) {
		if host, port, err := model.Endpoint(x); err == nil {
			p("remote %s %d", host, port)
		}
	}
	ciphers, fallback := openvpnCiphers, ""
	if l := model.List(s.Ciphers); len(l) > 0 {
		var names []string
		for _, x := range l {
			n := strings.ToUpper(string(x))
			names = append(names, n)
			if strings.HasSuffix(n, "CBC") && fallback == "" {
				fallback = n
			}
		}
		ciphers = strings.Join(names, ":")
	}
	p("data-ciphers %s", ciphers)
	if fallback != "" {
		p("data-ciphers-fallback %s", fallback)
	}
	if s.Digest != nil {
		p("auth %s", strings.ToUpper(string(*s.Digest)))
	}
	if model.Bool(s.Framing) {
		p("comp-lzo no")
	}
	if !model.Bool(s.AnyCertificate) {
		p("remote-cert-tls server")
	}
	if n := model.Str(s.ServerName); n != "" {
		p(`verify-x509-name "%s" name`, n)
	}
	// Everything is read and written again, so that nothing but PEM gets in here.
	if x, err := model.OpenvpnCertificates(model.Str(s.Authority)); err == nil {
		p("<ca>\n%s</ca>", x)
	}
	if model.Str(s.Certificate) != "" {
		x, err := model.OpenvpnCertificates(model.Str(s.Certificate))
		k, kerr := model.OpenvpnPrivateKey(model.Str(s.PrivateKey))
		if err == nil && kerr == nil {
			p("<cert>\n%s</cert>\n<key>\n%s</key>", x, k)
		}
	}
	if kind := model.OpenvpnProtection(s); kind != api.OpenvpnSettingsKeyProtectionOff {
		if k, err := model.OpenvpnSharedKey(model.Str(s.SharedKey), kind == api.OpenvpnSettingsKeyProtectionTlsCryptV2); err == nil {
			if s.KeyDirection != nil {
				p("key-direction %s", *s.KeyDirection)
			}
			p("<%[1]s>\n%[2]s</%[1]s>", kind, k)
		}
	}
	if model.Str(s.Username) != "" {
		p("<auth-user-pass>\n%s\n%s\n</auth-user-pass>", *s.Username, model.Str(s.Password))
	}
	return b.String()
}

// OpenvpnProfile is the file for a client of the server i.
func OpenvpnProfile(c model.Config, i api.Interface, cl api.OpenvpnClient, authority, certificate, key string) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	s := model.Openvpn(i)
	p("# %s on %s. This file holds a private key. Keep it to yourself.", cl.Name, model.Str(s.PublicAddress))
	p("client\ndev tun\nnobind\npersist-key\npersist-tun\nresolv-retry infinite")
	if model.OpenvpnTCP(s) {
		p("proto tcp-client")
	} else {
		p("proto udp\nexplicit-exit-notify 1")
	}
	p("remote %s %d\ntun-mtu %d", model.Str(s.PublicAddress), model.OpenvpnListens(s), TunnelMTU(c, i))
	p("remote-cert-tls server\nverify-x509-name %s name\ntls-version-min 1.2\ndata-ciphers %s", model.OpenvpnServer, openvpnCiphers)
	if model.OpenvpnPassword(s, cl) {
		p("auth-user-pass\nauth-retry interact") // asks for the code of the second factor
	}
	shared, _ := model.OpenvpnSharedKey(model.Str(s.SharedKey), false)
	p("<ca>\n%s</ca>\n<cert>\n%s</cert>\n<key>\n%s</key>\n<tls-crypt>\n%s</tls-crypt>", authority, certificate, key, shared)
	return b.String()
}
