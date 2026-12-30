package model

import (
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/api"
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

// FirstIPv4 returns the first fixed IPv4 address of i.
func FirstIPv4(i api.Interface) netip.Addr {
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
		switch d.Provider {
		case api.DynamicDnsProviderCloudflare:
			if Str(d.Password) == "" {
				v.add(p("password"), "Enter an API token that can edit the DNS records of the zone")
			}
		case api.DynamicDnsProviderDyndns2:
			if host, port, err := net.SplitHostPort(Str(d.Server)); err == nil {
				if _, _, err := PortRange(port); err != nil || strings.Contains(port, "-") || !HostName(host) {
					v.add(p("server"), "%q is not a host name", Str(d.Server))
				}
			} else if !HostName(Str(d.Server)) {
				v.add(p("server"), "Enter the host name of the service, such as dynupdate.no-ip.com")
			}
			for f, s := range map[string]string{"username": Str(d.Username), "password": Str(d.Password)} {
				if s == "" {
					v.add(p(f), "Enter the %s for the service", f)
				}
			}
		case api.DynamicDnsProviderUrl:
			if !updateAddress(strings.NewReplacer("{", "", "}", "").Replace(Str(d.Url))) {
				v.add(p("url"), "Enter an http or https address")
			}
		default:
			v.add(p("provider"), "%q is not a provider", d.Provider)
		}
	}
}

func (v *checker) multicast() {
	check := func(p []string, name string) {
		if i, ok := v.byName(name); !ok {
			v.add(p, "There is no interface named %q", name)
		} else if i.Mode == api.InterfaceModeNone && !DialsUp(i.Type) {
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

// MailServer splits the address of a mail server. The port follows from the
// encryption when it is not given.
func MailServer(a api.AlertTarget) (host, port string) {
	s := Str(a.Server)
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	if a.Security != nil {
		switch *a.Security {
		case api.AlertTargetSecurityTls:
			return s, "465"
		case api.AlertTargetSecurityNone:
			return s, "25"
		}
	}
	return s, "587"
}

func mailAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

func (v *checker) alerts() {
	seen := map[string]bool{}
	for _, a := range List(v.c.Alerts) {
		p := func(f string) []string { return at("alerts", a.Name, f) }
		if !nameRE.MatchString(a.Name) {
			v.add(at("alerts", a.Name), "%q is not a valid name. %s", a.Name, nameRule)
		}
		if seen[a.Name] {
			v.add(at("alerts", a.Name), "%q is used twice", a.Name)
		}
		seen[a.Name] = true
		if a.Events != nil {
			for _, e := range *a.Events {
				if !e.Valid() {
					v.add(p("events"), "%q is not an event", e)
				}
			}
		}
		switch a.Type {
		case api.AlertTargetTypeWebhook:
			if !updateAddress(Str(a.Url)) {
				v.add(p("url"), "Enter an http or https address")
			}
		case api.AlertTargetTypeEmail:
			host, port := MailServer(a)
			if _, err := netip.ParseAddr(host); err != nil && !HostName(host) {
				v.add(p("server"), "Enter the mail server, such as smtp.gmail.com:587")
			} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				v.add(p("server"), "%q is not a port", port)
			}
			if !mailAddress(Str(a.Sender)) {
				v.add(p("sender"), "Enter the e-mail address to send from")
			}
			if len(List(a.Recipients)) == 0 {
				v.add(p("recipients"), "Add an e-mail address")
			}
			for _, r := range List(a.Recipients) {
				if !mailAddress(r) {
					v.add(p("recipients"), "%q is not an e-mail address", r)
				}
			}
			if a.Security != nil && *a.Security == api.AlertTargetSecurityNone && Str(a.Password) != "" {
				v.add(p("security"), "A password must not be sent without encryption")
			}
		default:
			v.add(p("type"), "%q is not a type", a.Type)
		}
	}
}
