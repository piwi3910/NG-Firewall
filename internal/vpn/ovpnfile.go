package vpn

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// File is what an .ovpn file says.
type File struct {
	Settings api.OpenvpnSettings
	MTU      *int
	// NeedsPassword says that the server asks for a user name and password.
	NeedsPassword bool
	Notes         []string
}

// Settings of a file that change nothing here: this firewall does the same anyway,
// or they are about the program on a computer.
var quiet = strings.Fields(`client pull tls-client nobind persist-key persist-tun resolv-retry verb mute float topology route-delay
	route-method route-metric mute-replay-warnings replay-window reneg-sec reneg-bytes reneg-pkts ping ping-restart ping-exit ping-timer-rem keepalive auth-nocache
	auth-retry remote-random remote-random-hostname explicit-exit-notify fast-io sndbuf rcvbuf setenv setenv-safe push-peer-info connect-retry connect-retry-max
	connect-timeout server-poll-timeout hand-window tran-window tls-timeout tls-version-min tls-version-max tls-cipher tls-ciphersuites tls-groups tls-cert-profile
	ncp-disable ignore-unknown-option allow-compression allow-recursive-routing block-outside-dns register-dns windows-driver disable-dco link-mtu tun-mtu-extra
	mssfix mtu-disc mtu-test route-nopull route-noexec ifconfig-nowarn passtos nice comp-noadapt static-challenge block-ipv6 data-ciphers-fallback
	tun-ipv6 mlock dhcp-renew dhcp-release ip-win32 tap-sleep max-routes single-session tls-exit auth-token auth-token-user bind-dev lport inactive`)

// Settings that name a program, a script or a file of the system.
var commands = strings.Fields(`up down up-delay down-pre up-restart route-up route-pre-down ipchange tls-verify plugin learn-address client-connect
	client-disconnect client-crresponse auth-user-pass-verify tls-crypt-v2-verify script-security management management-client management-hold
	management-query-passwords management-query-proxy management-query-remote management-external-key management-external-cert management-forget-disconnect
	management-signal management-up-down management-log-cache management-client-user management-client-group management-client-auth log log-append status writepid cd chroot
	user group daemon syslog engine providers config iproute tmp-dir askpass pkcs11-providers pkcs11-id pkcs11-id-management
	cryptoapicert tls-export-cert crl-verify capath dev-node tls-keylogfile keying-material-exporter dns-updown mktun rmtun genkey setcon`)

var ciphers = []api.OpenvpnSettingsCiphers{"aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "aes-256-cbc", "aes-192-cbc", "aes-128-cbc"}

// words splits a line like OpenVPN does.
func words(l string) ([]string, error) {
	var out []string
	var w strings.Builder
	quote, in, escaped := rune(0), false, false
	for _, r := range l {
		switch {
		case escaped:
			w.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			escaped, in = true, true
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			w.WriteRune(r)
		case r == '"' || r == '\'':
			quote, in = r, true
		case r == ' ' || r == '\t':
			if in {
				out = append(out, w.String())
				w.Reset()
				in = false
			}
		case (r == '#' || r == ';') && !in:
			return out, nil
		default:
			w.WriteRune(r)
			in = true
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("a quote is not closed")
	}
	if in {
		out = append(out, w.String())
	}
	return out, nil
}

type remote struct{ host, port, protocol string }

// ReadFile takes the settings that the firewall knows out of an .ovpn file. The file
// comes from somebody else, so nothing in it is passed on as it is.
func ReadFile(text string) (File, error) { //nolint:gocyclo // one case per setting
	var f File
	s := &f.Settings
	s.Role = model.Ptr(api.OpenvpnSettingsRoleClient)
	note := func(format string, args ...any) {
		if t := fmt.Sprintf(format, args...); len(f.Notes) < 50 && !slices.Contains(f.Notes, t) {
			f.Notes = append(f.Notes, t)
		}
	}
	var remotes []remote
	var left, never, offered, wanted []string
	port, protocol, direction := strconv.Itoa(model.OpenvpnPort), "udp", ""
	block := -1 // the first remote of a <connection>
	forServers, dev := false, false
	outside := map[string]string{}

	lines := strings.Split(strings.TrimPrefix(strings.ReplaceAll(text, "\r\n", "\n"), "\ufeff"), "\n")
	for n := 0; n < len(lines); n++ {
		l := strings.TrimSpace(lines[n])
		if name, ok := strings.CutPrefix(l, "<"); ok && strings.HasSuffix(name, ">") {
			name = strings.TrimSuffix(name, ">")
			switch name {
			case "connection":
				block = len(remotes)
				continue
			case "/connection":
				block = -1
				continue
			}
			end := slices.IndexFunc(lines[n:], func(x string) bool { return strings.TrimSpace(x) == "</"+name+">" })
			if end < 0 {
				return f, fmt.Errorf("line %d: <%s> has no end", n+1, name)
			}
			body := strings.Join(lines[n+1:n+end], "\n")
			n += end
			var err error
			var x string
			switch name {
			case "ca":
				if x, err = model.OpenvpnCertificates(body); err == nil {
					s.Authority = &x
				}
			case "cert":
				if x, err = model.OpenvpnCertificates(body); err == nil {
					s.Certificate = &x
				}
			case "key":
				if x, err = model.OpenvpnPrivateKey(body); err == nil {
					s.PrivateKey = &x
				}
			case "extra-certs":
				left = append(left, name)
			case "tls-auth", "tls-crypt", "tls-crypt-v2":
				if x, err = model.OpenvpnSharedKey(body, name == "tls-crypt-v2"); err == nil {
					s.SharedKey, s.KeyProtection = &x, model.Ptr(api.OpenvpnSettingsKeyProtection(name))
				}
			case "auth-user-pass":
				f.NeedsPassword = true
				up := strings.Split(strings.TrimSpace(body), "\n")
				if up[0] != "" {
					s.Username = &up[0]
				}
				if len(up) > 1 {
					s.Password = &up[1]
				}
			case "pkcs12":
				return f, errors.New("the certificate and key are in the form PKCS #12. Ask for a file with <cert> and <key>")
			case "secret":
				return f, errors.New("this file uses one fixed key for everything, which OpenVPN gave up because it is not safe. Ask for a file with certificates")
			default:
				left = append(left, name)
			}
			if err != nil {
				return f, fmt.Errorf("line %d: <%s>: %w", n+1, name, err)
			}
			continue
		}
		w, err := words(l)
		if err != nil {
			return f, fmt.Errorf("line %d: %w", n+1, err)
		}
		if len(w) == 0 {
			continue
		}
		name := strings.TrimPrefix(w[0], "--")
		if name == "setenv" && len(w) > 2 && w[1] == "opt" {
			name, w = w[2], w[2:] // an option that older programs may not know
		}
		arg := func(n int) string {
			if n < len(w) {
				return w[n]
			}
			return ""
		}
		switch name {
		case "remote":
			r := remote{arg(1), arg(2), arg(3)}
			if len(remotes) < 64 {
				remotes = append(remotes, r)
			}
		case "proto":
			if block < 0 {
				protocol = arg(1)
			} else {
				for k := block; k < len(remotes); k++ {
					remotes[k].protocol = arg(1)
				}
			}
		case "port", "rport":
			port = arg(1)
		case "dev", "dev-type":
			dev = true
			if strings.HasPrefix(arg(1), "tap") {
				return f, errors.New("this VPN joins networks with Ethernet (dev tap). The firewall only supports tun, which carries IP")
			}
		case "secret":
			return f, errors.New("this file uses one fixed key for everything, which OpenVPN gave up because it is not safe. Ask for a file with certificates")
		case "fragment", "http-proxy", "http-proxy-option", "socks-proxy":
			return f, fmt.Errorf("this VPN needs the setting %s, which the firewall does not support", name)
		case "tls-auth":
			if direction == "" {
				direction = arg(2)
			}
			if arg(1) != "[inline]" {
				outside[name] = arg(1)
			}
		case "ca", "cert", "key", "tls-crypt", "tls-crypt-v2", "pkcs12":
			if arg(1) != "[inline]" {
				outside[name] = arg(1)
			}
		case "key-direction":
			direction = arg(1)
		case "auth-user-pass":
			f.NeedsPassword = true
		case "cipher":
			c := strings.ToLower(arg(1))
			if !slices.Contains(ciphers, api.OpenvpnSettingsCiphers(c)) {
				return f, fmt.Errorf("this VPN uses the encryption %s, which is not safe any more", arg(1))
			}
			wanted = append(wanted, c)
		case "data-ciphers", "ncp-ciphers":
			for c := range strings.SplitSeq(strings.ToLower(arg(1)), ":") {
				if c = strings.TrimPrefix(c, "?"); slices.Contains(ciphers, api.OpenvpnSettingsCiphers(c)) {
					wanted = append(wanted, c)
				}
			}
		case "auth":
			d := strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(arg(1)), "rsa-"), "-", "")
			switch d {
			case "sha1", "sha256", "sha384", "sha512":
				s.Digest = model.Ptr(api.OpenvpnSettingsDigest(d))
			case "none", "":
			default:
				return f, fmt.Errorf("this VPN uses the checksum %s, which the firewall does not support", arg(1))
			}
		case "comp-lzo":
			s.Framing = model.Ptr(true)
			note("The file turns compression on. The firewall sends nothing compressed, because that can leak what is inside")
		case "compress":
			note("The file uses a newer kind of compression, which the firewall does not support. If no traffic passes, ask for compression to be turned off on the server")
		case "remote-cert-tls", "ns-cert-type":
			forServers = arg(1) == "server"
		case "remote-cert-eku":
			forServers = strings.Contains(strings.ToLower(arg(1)), "server")
		case "verify-x509-name":
			if k := arg(2); k == "name" {
				s.ServerName = &w[1]
			} else {
				note("The file checks the name of the server as %q, which is left out. Set the name in the certificate as the server name", arg(1))
			}
		case "tun-mtu":
			if m, err := strconv.Atoi(arg(1)); err == nil && m != 1500 && m >= 1280 && m <= 9216 {
				f.MTU = &m
			}
		case "route", "route-ipv6", "redirect-gateway", "redirect-private":
			switch a, err := netip.ParseAddr(arg(1)); {
			case name == "redirect-gateway":
				note("The file wants to send all internet traffic through the tunnel. The firewall only does that for a policy that uses this interface as the way out")
			case name == "route" && err == nil && a.Is4():
				bits := 32
				if m := net.ParseIP(arg(2)).To4(); m != nil {
					bits, _ = net.IPMask(m).Size()
				}
				offered = append(offered, netip.PrefixFrom(a, bits).Masked().String())
			case name == "route-ipv6":
				if p, err := netip.ParsePrefix(arg(1)); err == nil {
					offered = append(offered, p.Masked().String())
				}
			}
		case "dhcp-option", "dns":
			note("DNS servers in the file are left out. Set them under DNS if you want to use them")
		default:
			switch {
			case slices.Contains(quiet, name):
			case slices.Contains(commands, name):
				never = append(never, name)
			default:
				left = append(left, name)
			}
		}
	}

	if !dev && len(remotes) == 0 {
		return f, errors.New("this is not an .ovpn file for a client. It names no server")
	}
	if len(remotes) == 0 {
		return f, errors.New("the file names no server to connect to")
	}
	var names []string
	for k, x := range outside {
		have := map[string]*string{"ca": s.Authority, "cert": s.Certificate, "key": s.PrivateKey}[k]
		if strings.HasPrefix(k, "tls-") {
			have = s.SharedKey
		}
		if have == nil {
			names = append(names, x)
		}
	}
	if len(names) > 0 {
		slices.Sort(names)
		return f, fmt.Errorf("the file only names other files: %s. Put their text into it, such as <ca> ... </ca>", clip(strings.Join(names, ", ")))
	}
	if s.Authority == nil {
		return f, errors.New("the file has no certificate of an authority (<ca>), so the firewall could not tell the server from somebody else")
	}

	tcp := func(p string) bool { return strings.HasPrefix(p, "tcp") }
	kind := remotes[0].protocol
	if kind == "" {
		kind = protocol
	}
	var servers []string
	for _, r := range remotes {
		if r.port == "" {
			r.port = port
		}
		if r.protocol == "" {
			r.protocol = protocol
		}
		if tcp(r.protocol) != tcp(kind) {
			note("Only the servers with the same protocol as the first one, %s, are used", map[bool]string{true: "tcp", false: "udp"}[tcp(kind)])
			continue
		}
		x := net.JoinHostPort(r.host, r.port)
		if _, _, err := model.Endpoint(x); err != nil {
			return f, err
		}
		if !slices.Contains(servers, x) {
			servers = append(servers, x)
		}
	}
	s.Servers = &servers
	if tcp(kind) {
		s.Protocol = model.Ptr(api.OpenvpnSettingsProtocolTcp)
	}
	if slices.ContainsFunc(wanted, func(c string) bool { return strings.HasSuffix(c, "cbc") }) {
		// The good ones first, for a server that can do them.
		var l []api.OpenvpnSettingsCiphers
		for _, c := range ciphers {
			if !strings.HasSuffix(string(c), "cbc") || slices.Contains(wanted, string(c)) {
				l = append(l, c)
			}
		}
		s.Ciphers = &l
	}
	if s.KeyProtection != nil && *s.KeyProtection == api.OpenvpnSettingsKeyProtectionTlsAuth && (direction == "0" || direction == "1") {
		s.KeyDirection = model.Ptr(api.OpenvpnSettingsKeyDirection(direction))
	}
	if !forServers {
		s.AnyCertificate = model.Ptr(true)
		if s.ServerName == nil {
			note("The file does not say how to tell the server from other clients of this VPN. Ask for its name, or turn off any-certificate and see whether it still connects")
		}
	}
	if len(offered) > 0 {
		note("The file has routes to %s. Add what you want to reach as remote networks", clip(strings.Join(offered, ", ")))
	}
	if len(never) > 0 {
		slices.Sort(never)
		note("The file wants to run programs or write files: %s. The firewall never does that", clip(strings.Join(slices.Compact(never), ", ")))
	}
	if len(left) > 0 {
		slices.Sort(left)
		note("The firewall does not know these settings and left them out: %s", clip(strings.Join(slices.Compact(left), ", ")))
	}
	f.NeedsPassword = f.NeedsPassword || s.Certificate == nil
	return f, nil
}

// clip keeps what a file says short and harmless to show.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}
