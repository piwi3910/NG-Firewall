package model

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
)

// The proxy listens on private ports of the firewall. The rules send traffic
// for a published service there, so a service works on an address that the
// provider changes, and next to the web interface on the same port.
const (
	proxyPortBase  = 20000
	proxyPortCount = 8000
	// ChallengePort is where the firewall answers a certificate authority.
	ChallengePort = 28000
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
	return len(l.Services) == 0 || l.Services[0].Mode == "http"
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
	names := slices.Clone(x.Domains)
	for i := range names {
		names[i] = strings.ToLower(names[i])
	}
	slices.Sort(names)
	dir := ""
	if c.Acme != nil {
		dir = Str(c.Acme.Directory)
	}
	h := sha256.Sum256([]byte(dir + "\n" + strings.Join(names, "\n")))
	return hex.EncodeToString(h[:12])
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ChallengeZones lists the zones where a certificate authority comes in and
// where no listener answers everybody on port 80 of every address.
func ChallengeZones(c Config) []string {
	var out []string
	for _, x := range Items(c.Certificates) {
		if z := Str(x.Zone); x.Challenge == "http" && z != "" && !slices.Contains(out, z) {
			out = append(out, z)
		}
	}
	for _, l := range Listeners(c) {
		if l.Port == 80 && !l.Address.IsValid() && len(l.Sources()) == 0 {
			out = slices.DeleteFunc(out, func(z string) bool { return z == l.Zone })
		}
	}
	return out
}

// managementPorts are the ports the firewall itself uses, per access.
var managementPorts = map[api.ZoneAccess]int{"https": 443, "ssh": 22, "dns": 53}

// Manages says whether the firewall itself answers on port for zone.
func Manages(z api.Zone, port int) bool {
	return z.Access != nil && slices.ContainsFunc(*z.Access, func(a api.ZoneAccess) bool { return managementPorts[a] == port })
}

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
		p := func(f string) []string { return at("dnsAccounts", a.Name, f) }
		if Str(a.Token) == "" {
			v.add(p("token"), "Enter the token or secret")
		}
		server := Str(a.Server)
		switch a.Provider {
		case "cloudflare", "digitalocean", "duckdns", "gandi", "hetzner":
			if server != "" || Str(a.KeyName) != "" || a.KeyAlgorithm != nil {
				v.add(p("server"), "Only rfc2136 has a server and a key")
			}
		case "rfc2136":
			_, err1 := netip.ParseAddr(server)
			_, err2 := netip.ParseAddrPort(server)
			if err1 != nil && err2 != nil {
				v.add(p("server"), "Enter the address of the DNS server")
			}
			if !HostName(Str(a.KeyName)) {
				v.add(p("keyName"), "Enter the name of the key")
			}
			if g := a.KeyAlgorithm; g != nil && *g != "hmac-sha256" && *g != "hmac-sha512" {
				v.add(p("keyAlgorithm"), "%q is not a supported algorithm", *g)
			}
		default:
			v.add(p("provider"), "%q is not a supported provider", a.Provider)
		}
	}
	var m api.Acme
	if v.c.Acme != nil {
		m = *v.c.Acme
	}
	if s := Str(m.Email); s != "" && !regexp.MustCompile(`^[^\s@<>,]+@[^\s@<>,]+$`).MatchString(s) {
		v.add(at("acme", "email"), "%q is not an email address", s)
	}
	if s := Str(m.Directory); s != "" && (!strings.HasPrefix(s, "https://") || strings.ContainsAny(s, " \t")) {
		v.add(at("acme", "directory"), "Enter an https address")
	}
	certs := keys(v, "certificates", Items(v.c.Certificates), func(x api.Certificate) string { return x.Name }, nameRE, nameRule)
	if len(certs) > 0 && !Bool(m.AcceptTerms) {
		v.add(at("acme", "acceptTerms"), "Accept the terms of the certificate authority to request certificates")
	}
	for _, x := range Items(v.c.Certificates) {
		p := func(f string) []string { return at("certificates", x.Name, f) }
		if len(x.Domains) == 0 {
			v.add(p("domains"), "Add a name")
		}
		if len(x.Domains) > 100 {
			v.add(p("domains"), "A certificate can have up to 100 names")
		}
		for i, d := range x.Domains {
			switch {
			case !publicName(d) || Str(m.Directory) == "" && !strings.Contains(d, "."):
				v.add(p("domains"), "%q is not a full domain name, such as www.example.com", d)
			case slices.ContainsFunc(x.Domains[:i], func(o string) bool { return strings.EqualFold(o, d) }):
				v.add(p("domains"), "%q is listed twice", d)
			case strings.HasPrefix(d, "*.") && x.Challenge != "dns":
				v.add(p("domains"), "%q needs the challenge dns", d)
			}
		}
		switch x.Challenge {
		case "http":
			ref(v, zones, "zone", Str(x.Zone), p("zone"))
			if Str(x.DnsAccount) != "" {
				v.add(p("dnsAccount"), "Only the challenge dns uses a DNS account")
			}
			if n := v.forwarded(Str(x.Zone), netip.Addr{}, 80); n != "" {
				v.add(p("zone"), "Port 80 is forwarded by %s, so the authority cannot reach the firewall", n)
			}
			for _, s := range Published(v.c) {
				if s.Port == 80 && s.Mode != "http" && slices.Contains(s.From, Str(x.Zone)) {
					v.add(p("zone"), "Port 80 is used by %s, so the authority cannot reach the firewall", s.Name)
				}
			}
		case "dns":
			ref(v, accounts, "DNS account", Str(x.DnsAccount), p("dnsAccount"))
			if Str(x.Zone) != "" {
				v.add(p("zone"), "Only the challenge http uses a zone")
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
			ref(v, certs, "certificate", Str(s.Certificate), p("certificate"))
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
			} else if x, ok := certs[Str(s.Certificate)]; ok && decrypts && !slices.ContainsFunc(x.Domains, func(d string) bool { return covers(d, h) }) {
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
		v.poolOf(poolOf(s), p)
	}
	said := map[string]bool{}
	for _, l := range Listeners(v.c) {
		v.listener(l, func(s api.PublishedService, f, format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			if k := s.Name + f + msg; !said[k] {
				said[k] = true
				v.add(at("publishedServices", s.Name, f), "%s", msg)
			}
		})
	}
}

// ownAddress keeps a service from taking the only address where a zone
// manages the firewall.
func (v *checker) ownAddress(s api.PublishedService, a netip.Addr, zones map[string]api.Zone, path []string) {
	for _, n := range s.From {
		if !Manages(zones[n], s.Port) {
			continue
		}
		for _, i := range v.c.Interfaces {
			as := List(i.Addresses)
			if len(as) != 1 || !slices.Contains(zones[n].Interfaces, i.Name) {
				continue
			}
			if p, err := netip.ParsePrefix(as[0]); err == nil && p.Addr() == a {
				v.add(path, "Zone %s needs port %d of %s to reach the firewall itself. Add another address to %s, or use another port", n, s.Port, a, i.Name)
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
			if mode != firstMode {
				add(s, "port", "Port %d from zone %s is already used by %s, which has another mode", l.Port, l.Zone, first.Name)
				continue
			}
			if mode == "tcp" || mode == "tls" {
				add(s, "port", "Port %d from zone %s is already used by %s", l.Port, l.Zone, first.Name)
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
				add(s, "hostNames", "%s already answers to the same name and path on port %d", o, l.Port)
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
	if len(s.Servers) == 0 {
		v.add(p("servers"), "Add a server")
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
