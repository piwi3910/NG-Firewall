package model

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// Tunnel reports whether t is a VPN tunnel. Such an interface has no link
// layer, so routes lead into it without a gateway.
func Tunnel(t api.InterfaceType) bool {
	return t == api.InterfaceTypeWireguard || t == api.InterfaceTypeIpsec || t == api.InterfaceTypeTailscale || t == api.InterfaceTypeOpenvpn
}

// Wireguard returns the WireGuard settings of i, never nil.
func Wireguard(i api.Interface) api.WireguardSettings {
	if i.Wireguard == nil {
		return api.WireguardSettings{}
	}
	return *i.Wireguard
}

// Peers returns the WireGuard peers of i.
func Peers(i api.Interface) []api.WireguardPeer {
	if p := Wireguard(i).Peers; p != nil {
		return *p
	}
	return nil
}

// Ipsec returns the IPsec settings of i, never nil.
func Ipsec(i api.Interface) api.IpsecSettings {
	if i.Ipsec == nil {
		return api.IpsecSettings{}
	}
	return *i.Ipsec
}

// Clients returns the IPsec clients of i.
func Clients(i api.Interface) []api.IpsecClient {
	if c := Ipsec(i).Clients; c != nil {
		return *c
	}
	return nil
}

// Tailscale returns the Tailscale settings of i, never nil.
func Tailscale(i api.Interface) api.TailscaleSettings {
	if i.Tailscale == nil {
		return api.TailscaleSettings{}
	}
	return *i.Tailscale
}

// Cloudflared returns the settings of a Cloudflare Tunnel, never nil.
func Cloudflared(i api.Interface) api.CloudflaredSettings {
	if i.Cloudflared == nil {
		return api.CloudflaredSettings{}
	}
	return *i.Cloudflared
}

// CloudflaredAddress is the address of the program behind the interface i: the
// one after that of the firewall, or before it at the end of the network.
func CloudflaredAddress(i api.Interface) (own, program netip.Prefix, ok bool) {
	l := List(i.Addresses)
	if len(l) != 1 {
		return own, program, false
	}
	own, err := netip.ParsePrefix(l[0])
	if err != nil || !own.Addr().Is4() || own.Bits() > 30 {
		return own, program, false
	}
	a := own.Addr().Next()
	if !own.Contains(a) || !own.Contains(a.Next()) { // the last one is for broadcasts
		a = own.Addr().Prev()
	}
	return own, netip.PrefixFrom(a, own.Bits()), true
}

// TailscalePort is the UDP port that other Tailscale devices connect to.
const TailscalePort = 41641

// ForUsers reports whether an IPsec interface is for people, not for a site.
func ForUsers(i api.Interface) bool {
	r := Ipsec(i).Role
	return r != nil && *r == api.IpsecSettingsRoleUsers
}

// PostQuantum tells whether an IPsec interface uses post-quantum key exchange.
func PostQuantum(s api.IpsecSettings) api.IpsecSettingsPostQuantum {
	if s.PostQuantum == nil {
		return api.IpsecSettingsPostQuantumPreferred
	}
	return *s.PostQuantum
}

// MayConnect reports whether a VPN client or peer may connect. It may not when
// it is turned off or has expired, or when its user has or has no right to use a VPN.
func MayConnect(c Config, disabled *bool, expires, user *string) bool {
	if Bool(disabled) || Ended(expires) {
		return false
	}
	if Str(user) == "" {
		return true
	}
	u, ok := User(c, *user)
	return ok && !Off(u) && MayUse(c, u.Name, nil, api.AccessVpn)
}

// TunnelID is the number that ties IPsec connections to their interface.
func TunnelID(name string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return max(h.Sum32(), 1)
}

// NewWireguardKey makes a private key.
func NewWireguardKey() string {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // the system has no randomness
	}
	return base64.StdEncoding.EncodeToString(k.Bytes())
}

// WireguardPublic returns the public key of a private key, or nothing.
func WireguardPublic(private string) string {
	b, err := base64.StdEncoding.DecodeString(private)
	if err != nil {
		return ""
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// NewPassword makes a password that is easy to type.
func NewPassword() string {
	s := strings.ToLower(rand.Text())
	return s[:5] + "-" + s[5:10] + "-" + s[10:15] + "-" + s[15:20]
}

// MakeSecrets fills in the VPN keys and passwords that the firewall makes
// itself. It reports whether there were any.
func MakeSecrets(c *Config) bool {
	made := makeAuthorities(c)
	for n := range c.Interfaces {
		i := &c.Interfaces[n]
		if i.Type == api.InterfaceTypeWireguard && Str(Wireguard(*i).PrivateKey) == "" {
			if i.Wireguard == nil {
				i.Wireguard = &api.WireguardSettings{}
			}
			i.Wireguard.PrivateKey = Ptr(NewWireguardKey())
			made = true
		}
		for k, cl := range Clients(*i) {
			if Str(cl.Password) == "" {
				(*i.Ipsec.Clients)[k].Password = Ptr(NewPassword())
				made = true
			}
		}
		if OpenvpnServes(*i) && Str(Openvpn(*i).SharedKey) == "" {
			if i.Openvpn == nil {
				i.Openvpn = &api.OpenvpnSettings{}
			}
			i.Openvpn.SharedKey = Ptr(NewOpenvpnKey())
			made = true
		}
	}
	if s := c.Sdwan; s != nil && Str(s.Name) != "" && Str(s.PrivateKey) == "" {
		s.PrivateKey = Ptr(NewWireguardKey())
		made = true
	}
	return made
}

// TakeSecrets fills in what MakeSecrets would make with what another
// configuration has there.
func TakeSecrets(c *Config, from Config) {
	takeAuthorities(c, from)
	for n := range c.Interfaces {
		i := &c.Interfaces[n]
		o, ok := FindInterface(from, i.Name)
		if !ok || o.Type != i.Type {
			continue
		}
		if k := Wireguard(o).PrivateKey; i.Type == api.InterfaceTypeWireguard && Str(k) != "" && Str(Wireguard(*i).PrivateKey) == "" {
			if i.Wireguard == nil {
				i.Wireguard = &api.WireguardSettings{}
			}
			i.Wireguard.PrivateKey = Ptr(*k)
		}
		if k := Openvpn(o).SharedKey; OpenvpnServes(*i) && OpenvpnServes(o) && Str(k) != "" && Str(Openvpn(*i).SharedKey) == "" {
			if i.Openvpn == nil {
				i.Openvpn = &api.OpenvpnSettings{}
			}
			i.Openvpn.SharedKey = Ptr(*k)
		}
		for k, cl := range Clients(*i) {
			for _, x := range Clients(o) {
				if x.Name == cl.Name && Str(cl.Password) == "" && Str(x.Password) != "" {
					(*i.Ipsec.Clients)[k].Password = Ptr(*x.Password)
				}
			}
		}
	}
	if s, o := c.Sdwan, from.Sdwan; s != nil && o != nil && Str(s.Name) != "" && Str(s.PrivateKey) == "" && Str(o.PrivateKey) != "" {
		s.PrivateKey = Ptr(*o.PrivateKey)
	}
}

func wireguardKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// HostOrAddress reports whether s is a DNS name or an IP address.
func HostOrAddress(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast()
	}
	return HostName(s) && strings.Trim(s, "0123456789.") != ""
}

// Endpoint splits "host:port".
func Endpoint(s string) (host string, port int, err error) {
	host, p, err := net.SplitHostPort(s)
	if err == nil {
		port, err = strconv.Atoi(p)
	}
	if err != nil || port < 1 || port > 65535 || !HostOrAddress(host) {
		return "", 0, fmt.Errorf("%q is not a name or address with a port, such as vpn.example.com:51820", s)
	}
	return host, port, nil
}

// networks checks a list of networks and returns the valid ones.
func (v *checker) networks(list []string, path []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		switch {
		case err != nil || p.Addr().Is4In6():
			v.add(path, "%q is not a network, such as 10.20.0.0/16", s)
		case p != p.Masked():
			v.add(path, "%s has a host part. Did you mean %s?", s, p.Masked())
		default:
			out = append(out, p)
		}
	}
	return out
}

func (v *checker) servers(list []string, path []string) {
	for _, s := range list {
		if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" {
			v.add(path, "%q is not an IP address", s)
		}
	}
}

func (v *checker) vpn() {
	ports := map[int]string{53: "DNS", 67: "DHCP", 123: "NTP"}
	tcp := map[int]string{22: "SSH", 53: "DNS", 80: "websites", WebPort(v.c): "the web interface"}
	ids := map[uint32]string{}
	users, tailscale, cloudflared := "", "", ""
	for _, i := range v.c.Interfaces {
		if i.Type == api.InterfaceTypeIpsec {
			ports[500], ports[4500] = i.Name, i.Name
		}
		if i.Type == api.InterfaceTypeTailscale {
			ports[TailscalePort] = i.Name
		}
	}
	routed := map[netip.Prefix]string{} // the firewall makes one route to each
	route := func(p netip.Prefix, i api.Interface, path []string) {
		if p.Bits() == 0 {
			return
		}
		if other, dup := routed[p]; dup {
			v.add(path, "%s is already behind %s", p, other)
		}
		routed[p] = i.Name
	}
	for _, i := range v.c.Interfaces {
		at := func(f ...string) []string { return append([]string{"interfaces", i.Name}, f...) }
		if i.Wireguard != nil && i.Type != api.InterfaceTypeWireguard {
			v.add(at("wireguard"), "Only an interface of the type wireguard has these settings")
		}
		if i.Ipsec != nil && i.Type != api.InterfaceTypeIpsec {
			v.add(at("ipsec"), "Only an interface of the type ipsec has these settings")
		}
		if i.Tailscale != nil && i.Type != api.InterfaceTypeTailscale {
			v.add(at("tailscale"), "Only an interface of the type tailscale has these settings")
		}
		if i.Cloudflared != nil && i.Type != api.InterfaceTypeCloudflared {
			v.add(at("cloudflared"), "Only an interface of the type cloudflared has these settings")
		}
		if i.Openvpn != nil && i.Type != api.InterfaceTypeOpenvpn {
			v.add(at("openvpn"), "Only an interface of the type openvpn has these settings")
		}
		switch i.Type {
		case api.InterfaceTypeOpenvpn:
			v.openvpn(i, ports, tcp, route)
		case api.InterfaceTypeCloudflared:
			if cloudflared != "" {
				v.add(at(), "%s is already a Cloudflare Tunnel. Only one can be", cloudflared)
			}
			cloudflared = i.Name
			v.cloudflared(i)
		case api.InterfaceTypeTailscale:
			if tailscale != "" {
				v.add(at(), "%s is already a Tailscale interface. Only one can be", tailscale)
			}
			tailscale = i.Name
			v.tailscale(i)
		case api.InterfaceTypeWireguard:
			v.wireguard(i, ports, route)
		case api.InterfaceTypeIpsec:
			if strings.Contains(i.Name, ".") {
				v.add(at(), "The name of an IPsec interface cannot have a dot")
			}
			id := TunnelID(i.Name)
			if other, dup := ids[id]; dup {
				v.add(at(), "This name cannot be used together with %s. Choose another", other)
			}
			ids[id] = i.Name
			if ForUsers(i) {
				if users != "" {
					v.add(at("ipsec", "role"), "%s is already for users. Only one interface can be", users)
				}
				users = i.Name
				v.ipsecUsers(i, route)
			} else {
				v.ipsecSite(i, route)
			}
		}
	}
}

func (v *checker) wireguard(i api.Interface, ports map[int]string, route func(netip.Prefix, api.Interface, []string)) {
	w := Wireguard(i)
	at := func(f ...string) []string { return append([]string{"interfaces", i.Name, "wireguard"}, f...) }
	if !wireguardKey(Str(w.PrivateKey)) {
		v.add(at("privateKey"), "This is not a WireGuard key. Leave it empty to get a new one")
	}
	if w.ListenPort != nil {
		if n := *w.ListenPort; n < 1 || n > 65535 {
			v.add(at("listenPort"), "The port must be between 1 and 65535")
		} else if other, dup := ports[n]; dup {
			v.add(at("listenPort"), "Port %d is already used by %s", n, other)
		} else {
			ports[n] = i.Name
		}
	}
	if a := Str(w.PublicAddress); a != "" && !HostOrAddress(a) {
		v.add(at("publicAddress"), "%q is not a name or address", a)
	}
	v.networks(List(w.ClientNetworks), at("clientNetworks"))
	v.servers(List(w.ClientDns), at("clientDns"))
	own := WireguardPublic(Str(w.PrivateKey))
	names, keys, nets := map[string]bool{}, map[string]string{}, map[netip.Prefix]string{}
	for _, p := range Peers(i) {
		pp := func(f ...string) []string { return at(append([]string{"peers", p.Name}, f...)...) }
		if !nameRE.MatchString(p.Name) {
			v.add(pp(), "%q is not a valid name. %s", p.Name, nameRule)
		}
		if names[p.Name] {
			v.add(pp(), "%q is used twice", p.Name)
		}
		names[p.Name] = true
		switch other, dup := keys[p.PublicKey]; {
		case !wireguardKey(p.PublicKey):
			v.add(pp("publicKey"), "Enter the public key of the peer")
		case p.PublicKey == own:
			v.add(pp("publicKey"), "This is the key of this firewall. Enter the one of the peer")
		case dup:
			v.add(pp("publicKey"), "%s has the same key", other)
		}
		keys[p.PublicKey] = p.Name
		if k := Str(p.PresharedKey); k != "" && !wireguardKey(k) {
			v.add(pp("presharedKey"), "This is not a WireGuard key")
		}
		if n := Int(p.KeepaliveSeconds); n < 0 || n > 65535 {
			v.add(pp("keepaliveSeconds"), "Use 0 to 65535 seconds")
		}
		if e := Str(p.Endpoint); e != "" {
			if _, _, err := Endpoint(e); err != nil {
				v.add(pp("endpoint"), "%v", err)
			}
		} else if w.ListenPort == nil {
			v.add(pp("endpoint"), "Neither side can start the connection. Set an endpoint here or a listen port on %s", i.Name)
		}
		v.vpnUser(p.User, pp("user"))
		v.end(p.Expires, pp("expires"))
		if len(List(p.Networks)) == 0 {
			v.add(pp("networks"), "Add the networks behind the peer, or its address")
		}
		for _, n := range v.networks(List(p.Networks), pp("networks")) {
			if other, dup := nets[n]; dup {
				v.add(pp("networks"), "%s already belongs to %s", n, other)
				continue
			}
			nets[n] = p.Name
			route(n, i, pp("networks"))
		}
	}
}

func (v *checker) cloudflared(i api.Interface) {
	if _, _, ok := CloudflaredAddress(i); !ok || i.Mode != api.InterfaceModeStatic {
		v.add([]string{"interfaces", i.Name, "addresses"}, "Give it one unused IPv4 address with room for a second one, such as 10.255.77.1/30")
	}
	// The token is data for a header and a file, so it must be what it claims.
	if b, err := base64.StdEncoding.DecodeString(Str(Cloudflared(i).Token)); err != nil || len(b) == 0 || b[0] != '{' {
		v.add([]string{"interfaces", i.Name, "cloudflared", "token"}, "Enter the token that the Cloudflare dashboard shows for the tunnel. It starts with eyJ")
	}
	for _, z := range v.c.Zones {
		if slices.Contains(z.Interfaces, i.Name) && !slices.Contains(List(z.Access), api.ZoneAccessDns) {
			v.add([]string{"zones", z.Name, "access"}, "Give this zone access to dns. %s needs it to find Cloudflare", i.Name)
		}
	}
}

func (v *checker) tailscale(i api.Interface) {
	t := Tailscale(i)
	at := func(f string) []string { return []string{"interfaces", i.Name, f} }
	if i.Mode != api.InterfaceModeNone || len(List(i.Addresses)) > 0 {
		v.add(at("mode"), "Set the mode to none. The Tailscale network assigns the address")
	}
	if i.Mtu != nil {
		v.add(at("mtu"), "Tailscale chooses the MTU itself")
	}
	if u := Str(t.ServerUrl); u != "" {
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" && p.Scheme != "http" || p.Hostname() == "" {
			v.add([]string{"interfaces", i.Name, "tailscale", "serverUrl"}, "Enter an address such as https://headscale.example.com")
		}
	}
	v.networks(List(t.Networks), []string{"interfaces", i.Name, "tailscale", "networks"})
}

func (v *checker) vpnUser(user *string, path []string) {
	if name := Str(user); name != "" {
		if _, ok := User(v.c, name); !ok {
			v.add(path, "There is no user named %q", name)
		}
	}
}

func (v *checker) unwanted(i api.Interface, role string, set map[string]bool) {
	for f, has := range set {
		if has {
			v.add([]string{"interfaces", i.Name, "ipsec", f}, "This has no use with the role %s", role)
		}
	}
}

func (v *checker) ipsecSite(i api.Interface, route func(netip.Prefix, api.Interface, []string)) {
	s := Ipsec(i)
	at := func(f string) []string { return []string{"interfaces", i.Name, "ipsec", f} }
	if a := Str(s.RemoteAddress); a != "" && !HostOrAddress(a) {
		v.add(at("remoteAddress"), "%q is not a name or address", a)
	}
	if _, err := netip.ParseAddr(Str(s.RemoteAddress)); err != nil && Str(s.RemoteId) == "" {
		v.add(at("remoteId"), "Enter the name the other firewall gives itself. It is only optional with a fixed remote address")
	}
	for f, id := range map[string]string{"localId": Str(s.LocalId), "remoteId": Str(s.RemoteId)} {
		if strings.ContainsAny(id, "%*") {
			v.add(at(f), "A name cannot have %% or *")
		}
	}
	if len(Str(s.PresharedKey)) < 8 {
		v.add(at("presharedKey"), "Use a shared secret of at least 8 characters")
	}
	v.networks(List(s.LocalNetworks), at("localNetworks"))
	for _, n := range v.networks(List(s.RemoteNetworks), at("remoteNetworks")) {
		route(n, i, at("remoteNetworks"))
	}
	v.unwanted(i, "site", map[string]bool{
		"serverName": Str(s.ServerName) != "", "addressPool": Str(s.AddressPool) != "", "addressPoolIpv6": Str(s.AddressPoolIpv6) != "",
		"clients": len(Clients(i)) > 0, "clientDns": len(List(s.ClientDns)) > 0, "certificate": Str(s.Certificate) != "",
	})
}

// PoolRange6 is the part of pool that IPsec users get addresses from. The rest
// is for the firewall itself.
func PoolRange6(pool netip.Prefix) (from, to netip.Addr) {
	b := pool.Masked().Addr().As16()
	b[13] = 1
	from = netip.AddrFrom16(b)
	b[14], b[15] = 0xff, 0xff
	return from, netip.AddrFrom16(b)
}

func (v *checker) ipsecUsers(i api.Interface, route func(netip.Prefix, api.Interface, []string)) {
	s := Ipsec(i)
	at := func(f ...string) []string { return append([]string{"interfaces", i.Name, "ipsec"}, f...) }
	if !HostOrAddress(Str(s.ServerName)) {
		v.add(at("serverName"), "Enter the name or address that users connect to")
	} else {
		v.certificateFor(Str(s.Certificate), Str(s.ServerName), at("certificate"))
	}
	free := func(pool netip.Prefix, f string) {
		route(pool, i, at(f))
		for _, o := range v.c.Interfaces {
			for _, a := range List(o.Addresses) {
				if p, err := netip.ParsePrefix(a); err == nil && p.Overlaps(pool) && o.Name != i.Name {
					v.add(at(f), "%s overlaps with %s on %s", pool, p, o.Name)
				}
			}
		}
	}
	if x := Str(s.AddressPoolIpv6); x != "" {
		pool, err := netip.ParsePrefix(x)
		if err != nil || !pool.Addr().Is6() || pool.Addr().Is4In6() || pool.Bits() != 64 || pool != pool.Masked() {
			v.add(at("addressPoolIpv6"), "Enter an IPv6 network with /64, such as fd00:9::/64")
		} else {
			free(pool, "addressPoolIpv6")
			from, to := PoolRange6(pool)
			for _, a := range List(i.Addresses) {
				if p, err := netip.ParsePrefix(a); err == nil && !p.Addr().Less(from) && !to.Less(p.Addr()) {
					v.add(at("addressPoolIpv6"), "Users get the addresses from %s to %s. Give the firewall another one, such as %s", from, to, pool.Addr().Next())
				}
			}
		}
	}
	if pool, err := netip.ParsePrefix(Str(s.AddressPool)); err != nil || !pool.Addr().Is4() || pool != pool.Masked() || pool.Bits() < 8 || pool.Bits() > 29 {
		v.add(at("addressPool"), "Enter an IPv4 network from /8 to /29, such as 10.9.0.0/24")
	} else {
		free(pool, "addressPool")
	}
	v.networks(List(s.LocalNetworks), at("localNetworks"))
	v.servers(List(s.ClientDns), at("clientDns"))
	names := map[string]bool{}
	for _, c := range Clients(i) {
		if !nameRE.MatchString(c.Name) {
			v.add(at("clients", c.Name), "%q is not a valid name. %s", c.Name, nameRule)
		}
		if names[c.Name] {
			v.add(at("clients", c.Name), "%q is used twice", c.Name)
		}
		names[c.Name] = true
		v.vpnUser(c.User, at("clients", c.Name, "user"))
		v.end(c.Expires, at("clients", c.Name, "expires"))
		if len(Str(c.Password)) < 8 {
			v.add(at("clients", c.Name, "password"), "Use at least 8 characters, or leave it empty to get a new password")
		}
	}
	v.unwanted(i, "users", map[string]bool{
		"remoteAddress": Str(s.RemoteAddress) != "", "remoteId": Str(s.RemoteId) != "", "localId": Str(s.LocalId) != "",
		"presharedKey": Str(s.PresharedKey) != "", "remoteNetworks": len(List(s.RemoteNetworks)) > 0,
	})
}
