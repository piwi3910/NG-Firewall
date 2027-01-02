package model

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/dnsproviders"
)

// The proxy listens on private ports of the firewall. The rules send traffic
// for a published service there, so a service works on an address that the
// provider changes, and next to the web interface on the same port.
const (
	proxyPortBase  = 20000
	proxyPortCount = 8000
	// ChallengePort is where the firewall answers a certificate authority.
	ChallengePort = 28000
	// TLSChallengePort is where it does so for the challenge tls-alpn.
	TLSChallengePort = 28014
)

// Listener is one port of the firewall, seen from one zone, where published
// services are offered. Each zone has its own, so that a service for one zone
// cannot be asked for from another.
type Listener struct {
	Zone    string
	Address netip.Addr // not valid means any address of the firewall
	Port    int
	Local   int // private port of the proxy
	// Services are offered here.
	Services []api.PublishedService
	// Redirects are https services whose visitors are sent on from here.
	Redirects []api.PublishedService
}

// HTTP says whether requests are looked at without decrypting them.
func (l Listener) HTTP() bool {
	return l.Mode() == "http"
}

func (l Listener) key() string { return fmt.Sprintf("%s %s %d", l.Zone, l.Address, l.Port) }

// All lists services and redirects.
func (l Listener) All() []api.PublishedService { return slices.Concat(l.Services, l.Redirects) }

// Sources lists the objects that may use the listener, or nothing when at
// least one service is for everyone.
func (l Listener) Sources() []string {
	var out []string
	for _, s := range l.All() {
		if len(List(s.Sources)) == 0 {
			return nil
		}
		out = append(out, List(s.Sources)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Published lists the services that are not turned off.
func Published(c Config) []api.PublishedService {
	return slices.DeleteFunc(Items(c.PublishedServices), func(s api.PublishedService) bool { return Bool(s.Disabled) })
}

// Listeners works out the listeners for all published services. Those for one
// address come before those for any address.
func Listeners(c Config) []Listener {
	type spot struct {
		zone string
		port int
	}
	type offer struct {
		api.PublishedService
		address  netip.Addr
		redirect bool
	}
	offers := map[spot][]offer{}
	for _, s := range Published(c) {
		a, _ := netip.ParseAddr(Str(s.Address))
		for _, z := range s.From {
			k := spot{z, s.Port}
			offers[k] = append(offers[k], offer{s, a, false})
			if Bool(s.RedirectHttp) && s.Mode == "https" {
				k.port = 80
				offers[k] = append(offers[k], offer{s, a, true})
			}
		}
	}
	var out []Listener
	for k, os := range offers {
		addrs := map[netip.Addr]bool{}
		for _, o := range os {
			addrs[o.address] = true
		}
		for a := range addrs {
			l := Listener{Zone: k.zone, Address: a, Port: k.port}
			for _, o := range os {
				switch {
				case o.address.IsValid() && o.address != a:
				case o.redirect:
					l.Redirects = append(l.Redirects, o.PublishedService)
				default:
					l.Services = append(l.Services, o.PublishedService)
				}
			}
			out = append(out, l)
		}
	}
	slices.SortFunc(out, func(a, b Listener) int { return strings.Compare(a.key(), b.key()) })
	// The number follows from the listener itself, so that it stays the same
	// when others come and go. Otherwise traffic could reach the listener of
	// another zone between loading the rules and the proxy.
	taken := map[int]bool{}
	for i := range out {
		h := fnv.New32a()
		h.Write([]byte(out[i].key()))
		n := int(h.Sum32() % proxyPortCount)
		for taken[n] {
			n = (n + 1) % proxyPortCount
		}
		taken[n] = true
		out[i].Local = proxyPortBase + n
	}
	slices.SortStableFunc(out, func(a, b Listener) int {
		return cmp.Compare(b2i(b.Address.IsValid()), b2i(a.Address.IsValid()))
	})
	return out
}

// Items returns the entries of an optional list.
func Items[T any](l *[]T) []T {
	if l == nil {
		return nil
	}
	return slices.Clone(*l)
}

// CertificateID names the files of a certificate. It follows from what the
// authority signs, so going back to an earlier configuration finds its
// certificate, and the files that use it are known without a look at the disk.
func CertificateID(c Config, x api.Certificate) string {
	if x.Challenge == "upload" {
		h := sha256.Sum256([]byte("upload\n" + Str(x.Chain) + "\n" + Str(x.Key)))
		return hex.EncodeToString(h[:12])
	}
	names := slices.Clone(x.Domains)
	for i := range names {
		names[i] = strings.ToLower(names[i])
	}
	slices.Sort(names)
	if !Requested(x) {
		return certificateID(c, x, names)
	}
	id := Str(AcmeOf(c, x).Directory) + "\n" + strings.Join(names, "\n")
	for _, s := range []string{kindOf(x.KeyType), Str(x.Profile), Str(x.PreferredChain)} {
		if s != "" {
			id += "\n\x00" + s
		}
	}
	h := sha256.Sum256([]byte(id))
	return hex.EncodeToString(h[:12])
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ChallengeZones lists the zones where a certificate authority comes in on port
// 80, or on port 443 for tls-alpn, and where no listener answers everybody on that
// port of every address.
func ChallengeZones(c Config, port int) []string {
	out := authorityZones(c, port)
	for _, l := range Listeners(c) {
		if l.Port == port && !l.Address.IsValid() && len(l.Sources()) == 0 {
			out = slices.DeleteFunc(out, func(z string) bool { return z == l.Zone })
		}
	}
	return out
}

func authorityZones(c Config, port int) []string {
	challenge := api.CertificateChallenge("http")
	if port == 443 {
		challenge = "tls-alpn"
	}
	var out []string
	for _, x := range Items(c.Certificates) {
		if z := Str(x.Zone); x.Challenge == challenge && z != "" && !slices.Contains(out, z) {
			out = append(out, z)
		}
	}
	return out
}

// Challenged says whether a certificate authority may come to l with tls-alpn.
func (l Listener) Challenged(c Config) bool {
	return l.Port == 443 && slices.Contains(authorityZones(c, 443), l.Zone)
}

// managementPorts are the ports the firewall itself uses, per access.
var managementPorts = map[api.ZoneAccess]int{"https": 443, "ssh": 22, "dns": 53}

// Manages says whether the firewall itself answers on port for zone.
func Manages(c Config, z api.Zone, port int) bool {
	return z.Access != nil && slices.ContainsFunc(*z.Access, func(a api.ZoneAccess) bool {
		return managementPorts[a] == port || a == api.ZoneAccessApi && port == WebPort(c)
	})
}

// Occupied says what already gets the IPv4 traffic from zone to a port of the firewall,
// or nothing. Without a valid addr that is any address of the firewall. An address
// just for something, with /32, does not stand in the way of the others, nor they
// in its way, as long as its policy comes first. c is an effective configuration.
func Occupied(c Config, zone string, addr netip.Addr, protocol string, port int) string {
	same := func(s string) bool {
		a, _ := netip.ParseAddr(s)
		if a == addr || addr.IsValid() {
			return a == addr
		}
		return !slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return slices.Contains(List(i.Addresses), s+"/32") })
	}
	six := func(s string) bool { a, err := netip.ParseAddr(s); return err == nil && a.Is6() }
	for _, d := range c.DestinationNat {
		if !Bool(d.Disabled) && !six(d.Target) && d.From == zone && string(d.Protocol) == protocol && Forwards(c, d, port) && same(Str(d.Address)) {
			return "the policy " + PolicyOf(d.Name)
		}
	}
	tcp := protocol == "tcp"
	if tcp {
		for _, l := range Listeners(c) {
			if l.Zone == zone && l.Port == port && !l.Address.Is6() && (!l.Address.IsValid() || !addr.IsValid() || l.Address == addr) {
				if slices.ContainsFunc(l.Services, func(s api.PublishedService) bool { return OfPortal(s.Name) }) {
					return "the SSL VPN portal"
				}
				return "a policy with a load balancer"
			}
		}
		if slices.Contains(authorityZones(c, port), zone) && (port == 80 || port == 443) {
			return "the certificate authority"
		}
	}
	if addr.IsValid() {
		return "" // an address just for this
	}
	for _, z := range c.Zones {
		if z.Name == zone && (tcp || port == 53) && Manages(c, z, port) {
			return "the firewall itself"
		}
	}
	if g, on := AiGateway(c); tcp && on && port == *g.Port && slices.Contains(List(g.From), zone) {
		return "the AI gateway"
	}
	return ""
}

var mailRE = regexp.MustCompile(`^[^\s@<>,]+@[^\s@<>,]+$`)
var pathRE = regexp.MustCompile(`^/[A-Za-z0-9._~/@:+=-]*$`)
var healthRE = regexp.MustCompile(`^/[A-Za-z0-9._~/@:+=?&,-]*$`)

// publicName accepts a host name, also with * as its first part.
func publicName(s string) bool {
	return HostName(strings.TrimPrefix(s, "*.")) && !strings.HasSuffix(s, ".") && !strings.Contains(s, "_") && !v4(s)
}

// covers says whether a certificate for domain is good for host.
func covers(domain, host string) bool {
	domain, host = strings.ToLower(domain), strings.ToLower(host)
	if domain == host {
		return true
	}
	parent, ok := strings.CutPrefix(domain, "*.")
	_, rest, _ := strings.Cut(host, ".")
	return ok && rest == parent && !strings.HasPrefix(host, "*.")
}

func (v *checker) certificates(zones map[string]api.Zone) map[string]api.Certificate {
	accounts := keys(v, "dnsAccounts", Items(v.c.DnsAccounts), func(a api.DnsAccount) string { return a.Name }, nameRE, nameRule)
	for _, a := range Items(v.c.DnsAccounts) {
		v.dnsAccount(a)
	}
	if v.c.Acme != nil {
		v.acme(*v.c.Acme, "acme")
	}
	authorities := v.authorities()
	certs := keys(v, "certificates", Items(v.c.Certificates), func(x api.Certificate) string { return x.Name }, nameRE, nameRule)
	for _, x := range Items(v.c.Certificates) {
		p := func(f string) []string { return at("certificates", x.Name, f) }
		v.keyType(x.KeyType, p("keyType"))
		if x.Challenge == FromUpload {
			v.uploaded(x)
			continue
		}
		requested := Requested(x)
		m := AcmeOf(v.c, x)
		if n := Str(x.Authority); n != "" || x.Challenge == FromOwn {
			ref(v, authorities, "authority", n, p("authority"))
			if a, ok := authorities[n]; ok {
				switch {
				case requested && a.Type != "acme":
					v.add(p("authority"), "%s signs by itself, so choose own-authority instead of proving the names", n)
				case x.Challenge == FromOwn && a.Type != "own":
					v.add(p("authority"), "%s is an ACME authority, so choose how to prove the names", n)
				case !requested && x.Challenge != FromOwn:
					v.add(p("authority"), "The authority has no use here")
				case requested && !Bool(a.AcceptTerms):
					v.add(at("authorities", n, "acceptTerms"), "Accept the terms of this authority to request certificates from it")
				}
			}
		} else if requested && !Bool(m.AcceptTerms) {
			v.add(at("acme", "acceptTerms"), "Accept the terms of the certificate authority to request certificates")
		}
		if x.Challenge != FromRequest && (Str(x.Chain) != "" || Str(x.Key) != "") {
			v.add(p("chain"), "Only a certificate that you upload has this. The authority sends its own")
		}
		if !requested && (Str(x.Profile) != "" || Str(x.PreferredChain) != "") {
			v.add(p("profile"), "Only ACME authorities offer a choice of certificates")
		}
		if len(x.Domains) == 0 {
			v.add(p("domains"), "Add a name")
		}
		if len(x.Domains) > 100 {
			v.add(p("domains"), "A certificate can have up to 100 names")
		}
		for i, d := range x.Domains {
			ip, err := netip.ParseAddr(d)
			switch {
			case slices.ContainsFunc(x.Domains[:i], func(o string) bool { return strings.EqualFold(o, d) }):
				v.add(p("domains"), "%q is listed twice", d)
			case err == nil && (ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.Is4In6() || ip.String() != d):
				v.add(p("domains"), "%q is not an address for a certificate", d)
			case err == nil && x.Challenge == "dns":
				v.add(p("domains"), "An address needs the challenge http or tls-alpn")
			case err == nil && requested && Str(m.Directory) == "" && Str(x.Profile) != "shortlived":
				v.add(p("domains"), "Let's Encrypt only issues certificates for addresses with the profile shortlived")
			case err == nil:
			case !publicName(d) || strings.Trim(d, "0123456789.") == "" || requested && Str(m.Directory) == "" && !strings.Contains(d, "."):
				v.add(p("domains"), "%q is not a full domain name, such as www.example.com", d)
			case strings.HasPrefix(d, "*.") && requested && x.Challenge != "dns":
				v.add(p("domains"), "%q needs the challenge dns", d)
			}
		}
		if !requested {
			if Str(x.Zone) != "" || Str(x.DnsAccount) != "" {
				v.add(p("challenge"), "Only names that are proven to an ACME authority need a zone or a DNS account")
			}
			if x.Challenge == FromRequest {
				if _, err := privateKey(Str(x.Key)); err != nil {
					v.pairError(err, p)
				} else if Str(x.Chain) != "" {
					if _, err := Pair(Str(x.Chain), Str(x.Key)); err != nil {
						var k KeyError
						if errors.As(err, &k) {
							err = errors.New("this certificate was made for another signing request")
						}
						v.add(p("chain"), "%s", err)
					}
				}
			}
			continue
		}
		switch x.Challenge {
		case "http", "tls-alpn":
			port, modes := 80, []api.PublishedServiceMode{"http"}
			if x.Challenge == "tls-alpn" {
				port, modes = 443, []api.PublishedServiceMode{"https", "tls", "tls-passthrough"}
			}
			ref(v, zones, "zone", Str(x.Zone), p("zone"))
			if Str(x.DnsAccount) != "" {
				v.add(p("dnsAccount"), "Only the challenge dns uses a DNS account")
			}
			if n := v.forwarded(Str(x.Zone), netip.Addr{}, port); n != "" {
				v.add(p("zone"), "Port %d is forwarded by %s, so the authority cannot reach the firewall", port, n)
			}
			for _, s := range Published(v.c) {
				if s.Port == port && !slices.Contains(modes, s.Mode) && slices.Contains(s.From, Str(x.Zone)) {
					v.add(p("zone"), "Port %d is used by %s, so the authority cannot reach the firewall", port, s.Name)
				}
			}
		case "dns":
			ref(v, accounts, "DNS account", Str(x.DnsAccount), p("dnsAccount"))
			if Str(x.Zone) != "" {
				v.add(p("zone"), "Only the challenges http and tls-alpn use a zone")
			}
		default:
			v.add(p("challenge"), "%q is not a challenge", x.Challenge)
		}
	}
	if n := Str(v.c.System.Certificate); n != "" {
		ref(v, certs, "certificate", n, at("system", "certificate"))
	}
	return certs
}

// uploaded checks a certificate that someone brings.
func (v *checker) uploaded(x api.Certificate) {
	p := func(f string) []string { return at("certificates", x.Name, f) }
	if Str(x.Zone) != "" || Str(x.DnsAccount) != "" {
		v.add(p("challenge"), "A certificate that you upload has no zone and no DNS account")
	}
	if Str(x.Authority) != "" || kindOf(x.KeyType) != "" || Str(x.Profile) != "" || Str(x.PreferredChain) != "" {
		v.add(p("challenge"), "A certificate that you upload has its own authority and kind of key already")
	}
	if len(x.Domains) > 0 {
		v.add(p("domains"), "Leave this empty. The names are in the certificate that you upload")
	}
	if _, err := Pair(Str(x.Chain), Str(x.Key)); err != nil {
		v.pairError(err, p)
	}
}

func (v *checker) dnsAccount(a api.DnsAccount) {
	p := func(f ...string) []string { return append(at("dnsAccounts", a.Name), f...) }
	provider, ok := dnsproviders.Find(a.Provider)
	if !ok {
		v.add(p("provider"), "%q is not a supported provider", a.Provider)
		return
	}
	if provider.Token == nil && Str(a.Token) != "" {
		v.add(p("token"), "%s has no token. It needs these settings: %s", provider.Name, strings.Join(needs(provider), ", "))
	} else if provider.Token != nil && Str(a.Token) == "" {
		v.add(p("token"), "Enter the token or secret")
	}
	set := map[string]bool{}
	for _, s := range Items(a.Settings) {
		known, ok := provider.Setting(s.Name)
		value, secret := Str(s.Value), Str(s.Secret)
		switch {
		case !ok:
			v.add(p("settings", s.Name), "%s has no setting %q", provider.Name, s.Name)
		case set[s.Name]:
			v.add(p("settings", s.Name), "%q is set twice", s.Name)
		case known.Secret && value != "":
			v.add(p("settings", s.Name, "value"), "%s is secret, so enter it as secret and not as value", known.Label)
		case !known.Secret && secret != "":
			v.add(p("settings", s.Name, "secret"), "%s is not secret, so enter it as value", known.Label)
		case strings.ContainsRune(value+secret, 0):
			v.add(p("settings", s.Name), "This is not text")
		}
		set[s.Name] = value+secret != ""
	}
	for _, s := range provider.Settings {
		if s.Required && !set[s.Name] {
			v.add(p("settings", s.Name), "%s needs %s (%s)", provider.Name, s.Label, s.Name)
		}
	}
	server := Str(a.Server)
	if a.Provider != "rfc2136" {
		if server != "" || Str(a.KeyName) != "" || a.KeyAlgorithm != nil {
			v.add(p("server"), "Only rfc2136 has a server and a key")
		}
		return
	}
	_, err1 := netip.ParseAddr(server)
	_, err2 := netip.ParseAddrPort(server)
	if err1 != nil && err2 != nil {
		v.add(p("server"), "Enter the address of the DNS server")
	}
	if !HostName(Str(a.KeyName)) {
		v.add(p("keyName"), "Enter the name of the key")
	}
	if g := a.KeyAlgorithm; g != nil && *g != "" && *g != "hmac-sha256" && *g != "hmac-sha512" {
		v.add(p("keyAlgorithm"), "%q is not a supported algorithm", *g)
	}
}

func needs(p dnsproviders.Provider) []string {
	var out []string
	for _, s := range p.Settings {
		if s.Required {
			out = append(out, s.Name)
		}
	}
	return out
}

// forwarded finds a port forward that takes tcp traffic for the firewall.
func (v *checker) forwarded(zone string, addr netip.Addr, port int) string {
	for _, d := range v.c.DestinationNat {
		a, _ := netip.ParseAddr(Str(d.Address))
		if !Bool(d.Disabled) && d.From == zone && d.Protocol == "tcp" && Forwards(v.c, d, port) &&
			(!a.IsValid() || !addr.IsValid() || a == addr) {
			return d.Name
		}
	}
	return ""
}

func byName[T any](items []T, name func(T) string) map[string]T {
	out := map[string]T{}
	for _, i := range items {
		out[name(i)] = i
	}
	return out
}

func (v *checker) published() {
	zones := byName(v.c.Zones, func(z api.Zone) string { return z.Name })
	addrs := byName(v.c.Addresses, func(a api.Address) string { return a.Name })
	certs := v.certificates(zones)
	keys(v, "publishedServices", Items(v.c.PublishedServices), func(s api.PublishedService) string { return s.Name }, nameRE, nameRule)
	for _, s := range Items(v.c.PublishedServices) {
		p := func(f ...string) []string { return append(at("publishedServices", s.Name), f...) }
		web := s.Mode == "https" || s.Mode == "http"
		decrypts := s.Mode == "https" || s.Mode == "tls"
		if !web && !decrypts && s.Mode != "tls-passthrough" && s.Mode != "tcp" {
			v.add(p("mode"), "%q is not a mode", s.Mode)
			continue
		}
		if len(s.From) == 0 {
			v.add(p("from"), "Choose a zone")
		}
		refs(v, zones, "zone", s.From, p("from"))
		refs(v, addrs, "address object", List(s.Sources), p("sources"))
		if s.Port < 1 || s.Port > 65535 {
			v.add(p("port"), "The port must be between 1 and 65535")
		}
		if a := Str(s.Address); a != "" {
			if x, err := netip.ParseAddr(a); err != nil || x.Zone() != "" || x.Is4In6() || x.IsUnspecified() || x.IsMulticast() || x.IsLoopback() {
				v.add(p("address"), "%q is not an IP address", a)
			} else {
				v.ownAddress(s, x, zones, p("address"))
			}
		}
		if decrypts {
			if s.Mode == "https" && !OfPortal(s.Name) {
				v.certified(v.c, certs, Str(s.Certificate), List(s.Certificates), List(s.HostNames), p("certificate"))
			} else {
				ref(v, certs, "certificate", Str(s.Certificate), p("certificate"))
			}
		} else if Str(s.Certificate) != "" {
			v.add(p("certificate"), "Only https and tls services use a certificate")
		}
		hosts := List(s.HostNames)
		if (s.Mode == "tcp" || s.Mode == "tls") && len(hosts) > 0 {
			v.add(p("hostNames"), "A %s service answers to any name", s.Mode)
		}
		for i, h := range hosts {
			if !publicName(h) {
				v.add(p("hostNames"), "%q is not a host name", h)
			} else if slices.ContainsFunc(hosts[:i], func(o string) bool { return strings.EqualFold(o, h) }) {
				v.add(p("hostNames"), "%q is listed twice", h)
			} else if x, ok := certs[Str(s.Certificate)]; ok && decrypts && !v.clusterNames(s) && !slices.ContainsFunc(ServiceCertificates(s), func(n string) bool {
				return slices.ContainsFunc(CertificateNames(certs[n]), func(d string) bool { return covers(d, h) })
			}) {
				v.add(p("hostNames"), "%q is not in the certificate %s", h, x.Name)
			}
		}
		if !web {
			for f, set := range map[string]bool{"path": Str(s.Path) != "", "healthPath": Str(s.HealthPath) != "", "sticky": Bool(s.Sticky)} {
				if set {
					v.add(p(f), "Only https and http services have this setting")
				}
			}
		}
		if x := Str(s.Path); x != "" && !pathRE.MatchString(x) {
			v.add(p("path"), "%q is not a path, such as /shop", x)
		}
		if s.Mode != "https" && Bool(s.RedirectHttp) {
			v.add(p("redirectHttp"), "Only https services can send visitors on")
		}
		if t := s.ServerTls; t != nil && *t != "" && *t != "none" && !web && !decrypts {
			v.add(p("serverTls"), "A %s service leaves encryption to the servers", s.Mode)
		}
		if len(s.Servers) == 0 && slices.ContainsFunc(List(v.raw.PublishedServices), func(o api.PublishedService) bool { return o.Name == s.Name }) {
			// Those that policies make can wait for a service in a Kubernetes cluster.
			v.add(p("servers"), "Add a server")
		}
		v.poolOf(poolOf(s), p)
	}
	v.webInterface(zones)
	said := map[string]bool{}
	for _, l := range Listeners(v.c) {
		if l.HTTP3(v.c) {
			if n := takesUDP(v.c, l); n != "" {
				for _, s := range l.Services {
					if w := WebsiteOf(v.c, s); Bool(w.Http3) && !said[w.Name+"http3"] {
						said[w.Name+"http3"] = true
						v.add(at("reverseProxies", w.Name, "http3"), "HTTP/3 needs UDP port %d from zone %s, which %s uses", l.Port, l.Zone, n)
					}
				}
			}
		}
		v.listener(l, func(s api.PublishedService, f, format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			if k := s.Name + f + msg; !said[k] {
				said[k] = true
				v.add(at("publishedServices", s.Name, f), "%s", msg)
			}
		})
	}
}

// ownAddress keeps a service from taking the last address where a zone manages
// the firewall.
func (v *checker) ownAddress(s api.PublishedService, a netip.Addr, zones map[string]api.Zone, path []string) {
	for _, n := range s.From {
		if i := v.lastAddress(zones[n], a, s.Port); i != "" {
			v.add(path, "Zone %s needs port %d of %s to reach the firewall itself. Add another address to %s, or use another port", n, s.Port, a, i)
		}
	}
}

// lastAddress names the interface of z where the firewall itself would no longer
// answer on port, because a and the addresses of other services and port forwards are
// all it has. Where it has IPv4, an IPv6 address alone does not count as a way in.
func (v *checker) lastAddress(z api.Zone, a netip.Addr, port int) string {
	if !Manages(v.c, z, port) {
		return ""
	}
	taken := map[netip.Addr]bool{a: true}
	for _, s := range Published(v.c) {
		if o, err := netip.ParseAddr(Str(s.Address)); err == nil && s.Port == port && slices.Contains(s.From, z.Name) {
			taken[o] = true
		}
	}
	for _, d := range v.c.DestinationNat {
		if o, ok := oneAddress(Str(d.Address)); ok && v.takes(d, z, port) {
			taken[o] = true
		}
	}
	for _, i := range v.c.Interfaces {
		if !slices.Contains(z.Interfaces, i.Name) || i.Mode == api.InterfaceModeDhcp {
			continue // the address from DHCP is not known here
		}
		var all, four []netip.Addr
		for _, x := range List(i.Addresses) {
			if p, err := netip.ParsePrefix(x); err == nil {
				if all = append(all, p.Addr()); p.Addr().Is4() {
					four = append(four, p.Addr())
				}
			}
		}
		if len(four) > 0 && a.Is4() {
			all = four
		}
		if slices.Contains(all, a) && !slices.ContainsFunc(all, func(o netip.Addr) bool { return !taken[o] }) {
			return i.Name
		}
	}
	return ""
}

// takes says whether a port forward gets all tcp traffic from z to port.
func (v *checker) takes(d api.DestinationNat, z api.Zone, port int) bool {
	return !Bool(d.Disabled) && d.From == z.Name && d.Protocol == "tcp" && Forwards(v.c, d, port) &&
		len(List(d.Sources))+len(List(d.Users))+len(List(d.Tags))+len(List(d.Dscp))+len(List(d.During)) == 0
}

// webInterface keeps the web interface and API on their port where a zone may use them.
// A port forward would take them away. Published services leave them alone, and
// would never answer if all their visitors come to that same address.
func (v *checker) webInterface(zones map[string]api.Zone) {
	port := WebPort(v.c)
	for _, d := range v.c.DestinationNat {
		z := zones[d.From]
		if !Manages(v.c, z, port) || !v.takes(d, z, port) {
			continue
		}
		if Str(d.Address) == "" {
			v.add(at("destinationNat", d.Name, "address"), "Zone %s needs port %d to reach the web interface. Enter another address of the firewall as destination, use another port, or remove https and api from the access of the zone", z.Name, port)
		} else if a, ok := oneAddress(*d.Address); ok {
			if i := v.lastAddress(z, a, port); i != "" {
				v.add(at("destinationNat", d.Name, "address"), "Zone %s needs port %d of %s to reach the web interface. Add another address to %s, or use another port", z.Name, port, a, i)
			}
		}
	}
	internet := InternetZones(v.c)
	for _, s := range Published(v.c) {
		for _, n := range s.From {
			if s.Port == port && Str(s.Address) == "" && Manages(v.c, zones[n], port) && slices.Contains(internet, n) {
				v.add(at("publishedServices", s.Name, "from"), "Visitors from zone %s would get the web interface or API on port %d. Remove https and api from the access of the zone, or enter an address just for this", n, port)
			}
		}
	}
}

// listener checks that everything offered on one port can live together.
func (v *checker) listener(l Listener, add func(s api.PublishedService, field, format string, args ...any)) {
	all := l.All()
	if n := v.forwarded(l.Zone, l.Address, l.Port); n != "" {
		add(all[0], "port", "Port %d from zone %s is already forwarded by %s", l.Port, l.Zone, n)
	}
	first := all[0]
	for _, s := range all[1:] {
		// One port has one answer to a new connection, before the name is known.
		if !slices.Equal(refusers(v.c, l.Zone, s), refusers(v.c, l.Zone, first)) {
			add(s, "from", "A policy that refuses traffic stands between %s and %s, which share port %d. Put both above it or both below it", first.Name, s.Name, l.Port)
		}
	}
	seen := map[string]string{}
	for i, s := range all {
		mode := s.Mode
		if i >= len(l.Services) {
			mode = "http" // a redirect
		}
		if i > 0 {
			firstMode := first.Mode
			if len(l.Services) == 0 {
				firstMode = "http"
			}
			// Which of these two it is shows in how the connection begins.
			named := func(m api.PublishedServiceMode) bool { return m == "https" || m == "tls-passthrough" }
			if mode != firstMode && !(named(mode) && named(firstMode)) {
				add(s, "port", "Port %d from zone %s is already used by %s, which has another mode", l.Port, l.Zone, first.Name)
				continue
			}
			if mode == "tcp" || mode == "tls" {
				add(s, "port", "Port %d from zone %s is already used by %s", l.Port, l.Zone, shortName(first.Name))
				continue
			}
		}
		hosts := List(s.HostNames)
		if len(hosts) == 0 {
			hosts = []string{""}
		}
		for _, h := range hosts {
			k := strings.ToLower(h) + strings.TrimRight(Str(s.Path), "/")
			if o, dup := seen[k]; dup && o != s.Name {
				add(s, "hostNames", "%s already answers to the same name and path on port %d", shortName(o), l.Port)
			}
			seen[k] = s.Name
		}
	}
}

// poolOf returns the servers of a published service.
func poolOf(s api.PublishedService) api.ServerPool {
	pool := api.ServerPool{Name: s.Name, Servers: s.Servers, Sticky: s.Sticky, HealthPath: s.HealthPath, HealthSeconds: s.HealthSeconds}
	if s.ServerTls != nil {
		pool.ServerTls = ptr(api.ServerPoolServerTls(*s.ServerTls))
	}
	if s.Balance != nil {
		pool.Balance = ptr(api.ServerPoolBalance(*s.Balance))
	}
	return pool
}

// poolOf checks how a pool shares the work, and its servers.
func (v *checker) poolOf(s api.ServerPool, p func(...string) []string) {
	addrs := byName(v.c.Addresses, func(a api.Address) string { return a.Name })
	if x := Str(s.HealthPath); x != "" && !healthRE.MatchString(x) {
		v.add(p("healthPath"), "%q is not a path, such as /health", x)
	}
	if t := s.ServerTls; t != nil && *t != "" && *t != "none" {
		if *t != "verify" && *t != "no-verify" {
			v.add(p("serverTls"), "%q is not a choice", *t)
		}
	}
	if b := s.Balance; b != nil && *b != "" && !slices.Contains([]api.ServerPoolBalance{"round-robin", "least-connections", "source"}, *b) {
		v.add(p("balance"), "%q is not a way to choose", *b)
	}
	if n := s.HealthSeconds; n != nil && (*n < 1 || *n > 3600) {
		v.add(p("healthSeconds"), "Check between every 1 and 3600 seconds")
	}
	seen := map[string]bool{}
	for _, x := range s.Servers {
		sp := func(f string) []string { return p("servers", x.Name, f) }
		if !nameRE.MatchString(x.Name) {
			v.add(sp("name"), "%q is not a valid name. %s", x.Name, nameRule)
		}
		if seen[x.Name] {
			v.add(sp("name"), "%q is used twice", x.Name)
		}
		seen[x.Name] = true
		_, object := addrs[x.Address]
		ip, err := netip.ParseAddr(x.Address)
		if err == nil && (ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast()) || err != nil && !object && !HostName(x.Address) {
			v.add(sp("address"), "%q is not an address, host name or address object", x.Address)
		}
		if x.Port < 1 || x.Port > 65535 {
			v.add(sp("port"), "The port must be between 1 and 65535")
		}
		if x.Weight != nil && (*x.Weight < 1 || *x.Weight > 256) {
			v.add(sp("weight"), "The weight must be between 1 and 256")
		}
	}
}
