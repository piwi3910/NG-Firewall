package model

import (
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	ddns "github.com/azrtydxb/Kuvryn-Guard/internal/ddns/services"
)

// Options that the firewall sets itself, or that are part of the protocol.
var ownOptions = map[int]string{
	0: "", 1: "", 6: "Use the DNS servers setting for these", 50: "", 51: "Use the lease time for this",
	52: "", 53: "", 54: "", 55: "", 56: "", 57: "", 58: "", 59: "", 61: "", 82: "", 255: "",
}

func (v *checker) dhcpExtras() {
	servers := map[string]bool{}
	for _, d := range v.c.Dhcp {
		servers[d.Interface] = true
		seen := map[int]bool{}
		for _, o := range List(d.Options) {
			p := at("dhcp", d.Interface, "options", o.Code)
			n, err := strconv.Atoi(o.Code)
			if err != nil || strconv.Itoa(n) != o.Code || n < 0 || n > 255 {
				v.add(p, "%q is not an option number between 1 and 254", o.Code)
				continue
			}
			if why, own := ownOptions[n]; own {
				v.add(p, "%s", strings.TrimSpace("The firewall sets option "+o.Code+" itself. "+why))
			}
			if seen[n] {
				v.add(p, "Option %d is there twice", n)
			}
			seen[n] = true
			if strings.ContainsAny(o.Value, `"\#`) || len(o.Value) > 255 {
				v.add(join(p, "value"), `The value can have up to 255 characters, without ", \ and #`)
			}
		}
	}
	seen := map[string]bool{}
	for _, r := range List(v.c.DhcpRelay) {
		p := at("dhcpRelay", r.Interface)
		i, ok := v.byName(r.Interface)
		if !ok {
			v.add(p, "There is no interface named %q", r.Interface)
		} else if a, b := ByFamily(List(r.Servers)); !FirstIPv4(i).IsValid() && len(b) == 0 || !FirstIPv4(i).IsValid() && len(a) > 0 {
			v.add(p, "%s needs a fixed IPv4 address, so the server knows which network asks", r.Interface)
		} else if !FirstIPv6(i).IsValid() && len(b) > 0 {
			v.add(p, "%s needs a fixed IPv6 address, so the server knows which network asks", r.Interface)
		} else if Str(i.PrefixFrom) != "" && len(b) > 0 {
			v.add(p, "Devices on %s choose an address from the prefix of the provider. Use that or a DHCPv6 server, not both", r.Interface)
		}
		if servers[r.Interface] {
			v.add(p, "%s has a DHCP server already. Use one or the other", r.Interface)
		}
		if seen[r.Interface] {
			v.add(p, "%q is used twice", r.Interface)
		}
		seen[r.Interface] = true
		if len(List(r.Servers)) == 0 {
			v.add(join(p, "servers"), "Add the address of a DHCP server")
		}
		for _, s := range List(r.Servers) {
			if _, ok := oneAddress(s); !ok {
				v.add(join(p, "servers"), "%q is not an IP address", s)
			}
		}
	}
}

// FirstIPv6 returns the first fixed IPv6 address of i.
func FirstIPv6(i api.Interface) netip.Addr {
	for _, a := range List(i.Addresses) {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is6() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// FirstIPv4 returns the first fixed IPv4 address of i. With DHCP there is none:
// those that are set there only come on top of the one from the server.
func FirstIPv4(i api.Interface) netip.Addr {
	if i.Mode == api.InterfaceModeDhcp {
		return netip.Addr{}
	}
	for _, a := range List(i.Addresses) {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

func (v *checker) serverList(p []string, l *[]string) {
	if len(List(l)) == 0 {
		v.add(p, "Add the address of a server")
	}
	for _, s := range List(l) {
		if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			v.add(p, "%q is not an IP address", s)
		}
	}
}

func (v *checker) dnsExtras() {
	seen := map[string]bool{}
	for _, f := range List(v.c.Dns.EncryptedForwarders) {
		p := at("dns", "encryptedForwarders", f.Name)
		if _, err := netip.ParseAddr(f.Name); err == nil || !HostName(f.Name) {
			v.add(p, "%q is not a host name. Use the name in the certificate, such as dns.quad9.net", f.Name)
		}
		if seen[f.Name] {
			v.add(p, "%q is used twice", f.Name)
		}
		seen[f.Name] = true
		v.serverList(join(p, "addresses"), f.Addresses)
	}
	seen = map[string]bool{}
	for _, d := range List(v.c.Dns.Domains) {
		p := at("dns", "domains", d.Name)
		n := strings.ToLower(strings.TrimSuffix(d.Name, "."))
		if !HostName(d.Name) {
			v.add(p, "%q is not a domain name", d.Name)
		} else if own := strings.TrimSuffix(Str(v.c.Dns.Domain), "."); strings.EqualFold(n, own) {
			v.add(p, "%s is the domain of this firewall", d.Name)
		}
		if seen[n] {
			v.add(p, "%q is used twice", d.Name)
		}
		seen[n] = true
		v.serverList(join(p, "servers"), d.Servers)
	}
}

func updateAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http")
}

func (v *checker) dynamicDns() {
	seen := map[string]bool{}
	for _, d := range List(v.c.DynamicDns) {
		p := func(f string) []string { return at("dynamicDns", d.Hostname, f) }
		if !HostName(d.Hostname) || !strings.Contains(strings.TrimSuffix(d.Hostname, "."), ".") {
			v.add(at("dynamicDns", d.Hostname), "%q is not a full name, such as home.example.com", d.Hostname)
		}
		if seen[d.Hostname] {
			v.add(at("dynamicDns", d.Hostname), "%q is used twice", d.Hostname)
		}
		seen[d.Hostname] = true
		v.hostPart(d.HostPart, p("hostPart"))
		if _, ok := v.byName(d.Interface); !ok {
			v.add(p("interface"), "Choose the interface whose address to publish")
		}
		v.dynamicDnsService(d, p)
	}
}

// DNSAccountNamed finds a DNS account by its name.
func DNSAccountNamed(l []api.DnsAccount, name string) (api.DnsAccount, bool) {
	i := slices.IndexFunc(l, func(a api.DnsAccount) bool { return a.Name == name })
	if i < 0 {
		return api.DnsAccount{}, false
	}
	return l[i], true
}

func (v *checker) dynamicDnsService(d api.DynamicDns, p func(string) []string) {
	s, ok := ddns.Find(d.Provider)
	if !ok {
		v.add(p("provider"), "%q is not a service that the firewall knows. Use dyndns2 or url for another one", d.Provider)
		return
	}
	if s.NoIPv6 && (Bool(d.Ipv6) || Str(d.HostPart) != "") {
		v.add(p("ipv6"), "%s takes no IPv6 addresses", s.Name)
	}
	if n := Str(d.Account); n != "" {
		a, ok := DNSAccountNamed(List(v.c.DnsAccounts), n)
		switch {
		case s.Account == "":
			v.add(p("account"), "%s does not work with a DNS account. Enter what it needs here", s.Name)
		case !ok:
			v.add(p("account"), "There is no DNS account named %q", n)
		case a.Provider != s.Account:
			v.add(p("account"), "The DNS account %s is for another provider than %s", n, s.Name)
		}
		return
	}
	if s.AccountOnly {
		v.add(p("account"), "%s needs a DNS account. Add one with the provider %s, and choose it here", s.Name, s.Account)
		return
	}
	for _, x := range []struct {
		field string
		value *string
		ask   *ddns.Ask
	}{{"username", d.Username, s.Username}, {"password", d.Password, s.Password}, {"record", d.Record, s.Record}} {
		if x.ask != nil && !x.ask.Optional && Str(x.value) == "" {
			v.add(p(x.field), "Enter this for %s: %s", s.Name, x.ask.Label)
		}
	}
	if s.Server != nil {
		server := Str(d.Server)
		host, port, err := net.SplitHostPort(server)
		if err != nil {
			host, port = server, "1"
		}
		_, notAddress := netip.ParseAddr(host)
		if _, _, err := PortRange(port); err != nil || strings.Contains(port, "-") || (!HostName(host) && notAddress != nil) {
			v.add(p("server"), "Enter the name or address of the server")
		}
	}
	if s.Address != nil && !updateAddress(strings.NewReplacer("{", "", "}", "").Replace(Str(d.Url))) {
		v.add(p("url"), "Enter an http or https address")
	}
	if strings.ContainsAny(Str(d.Username)+Str(d.Password)+Str(d.Record), "\r\n\x00") {
		v.add(p("password"), "A user name or password cannot have line breaks")
	}
}

func (v *checker) multicast() {
	check := func(p []string, name string) {
		if i, ok := v.byName(name); !ok {
			v.add(p, "There is no interface named %q", name)
		} else if Unaddressed(i) {
			v.add(p, "%s has no address", name)
		}
	}
	if m := v.c.Mdns; m != nil {
		p := at("mdns", "interfaces")
		l := List(m.Interfaces)
		if len(l) == 1 {
			v.add(p, "Add a second interface. Discovery between networks needs at least two")
		}
		for n, i := range l {
			check(p, i)
			if x, _ := v.byName(i); DialsUp(x.Type) {
				v.add(p, "%s goes to the internet. Devices there must not be announced", i)
			}
			if slices.Contains(l[:n], i) {
				v.add(p, "%q is listed twice", i)
			}
		}
	}
	if g := v.c.IgmpProxy; g != nil && (Str(g.Upstream) != "" || len(List(g.Downstream)) > 0) {
		if Str(g.Upstream) == "" {
			v.add(at("igmpProxy", "upstream"), "Choose the interface where the television comes in")
		} else {
			check(at("igmpProxy", "upstream"), Str(g.Upstream))
		}
		p := at("igmpProxy", "downstream")
		l := List(g.Downstream)
		if len(l) == 0 {
			v.add(p, "Add an interface with television receivers")
		}
		for n, i := range l {
			check(p, i)
			if i == Str(g.Upstream) {
				v.add(p, "%s is where the television comes in", i)
			}
			if slices.Contains(l[:n], i) {
				v.add(p, "%q is listed twice", i)
			}
		}
	}
}
