package model

import (
	"net/netip"
	"regexp"
	"slices"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// The secret ends up on a line of the settings of hostapd.
var remoteSecretRE = regexp.MustCompile(`^[!-~]{1,128}$`)

// RadiusServers lists the RADIUS servers elsewhere.
func RadiusServers(c Config) []api.RadiusServer { return List(c.RadiusServers) }

// RadiusSettings returns the settings of the built-in server, never nil.
func RadiusSettings(c Config) api.Radius {
	if c.Radius == nil {
		return api.Radius{}
	}
	return *c.Radius
}

// RadiusRemote reports whether features ask the servers elsewhere, unless they choose their own.
func RadiusRemote(c Config) bool {
	u := RadiusSettings(c).Use
	return u != nil && *u == api.RadiusUseRemote
}

// serversNamed returns the servers with these names in their order, without those that are off.
func serversNamed(c Config, names []string) []api.RadiusServer {
	var out []api.RadiusServer
	for _, n := range names {
		for _, s := range RadiusServers(c) {
			if s.Name == n && !Bool(s.Disabled) {
				out = append(out, s)
			}
		}
	}
	return out
}

// RadiusDefault returns the servers elsewhere that features use by default, or none
// while that is the built-in one.
func RadiusDefault(c Config) []api.RadiusServer {
	if !RadiusRemote(c) {
		return nil
	}
	return serversNamed(c, List(RadiusSettings(c).Servers))
}

// SignInServers returns the servers from the list that a sign-in service asks. It is
// empty for one with an address of its own.
func SignInServers(c Config, p api.Provider) []api.RadiusServer {
	if p.Type != api.ProviderTypeRadius || Str(p.Server) != "" {
		return nil
	}
	if own := List(p.RadiusServers); len(own) > 0 {
		return serversNamed(c, own)
	}
	return RadiusDefault(c)
}

// WifiRemote reports whether a network with accounts asks servers elsewhere, and which.
func WifiRemote(c Config, i api.Interface) ([]api.RadiusServer, bool) {
	w := Wifi(i)
	remote := RadiusRemote(c)
	if w.Radius != nil {
		remote = *w.Radius == api.WifiSettingsRadiusRemote
	}
	if !remote {
		return nil, false
	}
	if own := List(w.RadiusServers); len(own) > 0 {
		return serversNamed(c, own), true
	}
	return serversNamed(c, List(RadiusSettings(c).Servers)), true
}

// RadiusTLS reports whether a server is asked over TLS.
func RadiusTLS(s api.RadiusServer) bool {
	return s.Transport != nil && *s.Transport == api.RadiusServerTransportTls
}

// RadiusPorts returns the ports for authentication and accounting.
func RadiusPorts(s api.RadiusServer) (auth, acct int) {
	auth, acct = 1812, 1813
	if RadiusTLS(s) {
		auth = 2083
	}
	if s.Port != nil {
		auth = *s.Port
	}
	if s.AccountingPort != nil {
		acct = *s.AccountingPort
	}
	return auth, acct
}

func (v *checker) radiusServers() {
	c := v.c
	known := byName(RadiusServers(c), func(s api.RadiusServer) string { return s.Name })
	keys(v, "radiusServers", RadiusServers(c), func(s api.RadiusServer) string { return s.Name }, nameRE, nameRule)
	for _, s := range RadiusServers(c) {
		p := func(f string) []string { return at("radiusServers", s.Name, f) }
		if a, err := netip.ParseAddr(s.Address); err == nil && (a.IsUnspecified() || a.IsMulticast() || a.Zone() != "") || err != nil && !HostName(s.Address) {
			v.add(p("address"), "Enter the name or IP address of the server")
		}
		if s.Transport != nil && !s.Transport.Valid() {
			v.add(p("transport"), "Choose udp or tls")
		}
		if x := Str(s.Secret); x == "" && !RadiusTLS(s) {
			v.add(p("secret"), "Enter the secret shared with the server")
		} else if x != "" && !remoteSecretRE.MatchString(x) {
			v.add(p("secret"), "Use 1 to 128 letters without accents, digits and signs, without spaces")
		}
		for f, n := range map[string]*int{"port": s.Port, "accountingPort": s.AccountingPort} {
			if n != nil && (*n < 1 || *n > 65535) {
				v.add(p(f), "A port is a number from 1 to 65535")
			}
		}
		if t := s.TimeoutSeconds; t != nil && (*t < 1 || *t > 10) {
			v.add(p("timeoutSeconds"), "Enter 1 to 10 seconds")
		}
		if x := Str(s.Certificate); x != "" {
			if _, err := Certificate(x); err != nil {
				v.add(p("certificate"), "This is not a certificate")
			}
		}
		v.certificateFor(Str(s.ClientCertificate), "", p("clientCertificate"))
	}
	if r := c.Radius; r != nil {
		if r.Use != nil && !r.Use.Valid() {
			v.add(at("radius", "use"), "Choose built-in or remote")
		}
		refs(v, known, "RADIUS server", List(r.Servers), at("radius", "servers"))
		if RadiusRemote(c) && len(RadiusDefault(c)) == 0 {
			v.add(at("radius", "servers"), "Choose a remote RADIUS server that is not disabled")
		}
	}
	for _, x := range Providers(c) {
		p := at("signIn", "providers", x.Name, "radiusServers")
		refs(v, known, "RADIUS server", List(x.RadiusServers), p)
		if x.Type != api.ProviderTypeRadius || Bool(x.Disabled) {
			continue
		}
		if Str(x.Server) != "" {
			if len(List(x.RadiusServers)) > 0 {
				v.add(p, "Enter a server, or choose RADIUS servers from the list, but not both")
			}
		} else if len(SignInServers(c, x)) == 0 {
			v.add(p, "Choose a remote RADIUS server that is not disabled, or make remote servers the default for the firewall")
		}
	}
	for _, i := range c.Interfaces {
		p := func(f string) []string { return at("interfaces", i.Name, "wifi", f) }
		refs(v, known, "RADIUS server", List(Wifi(i).RadiusServers), p("radiusServers"))
		if r := Wifi(i).Radius; r != nil && !r.Valid() {
			v.add(p("radius"), "Choose built-in or remote")
		}
		if !WifiAccessPoint(i) || WifiSecurity(i) != api.WifiSettingsSecurityAccounts {
			continue
		}
		servers, remote := WifiRemote(c, i)
		if remote && len(servers) == 0 {
			v.add(p("radiusServers"), "Choose a remote RADIUS server that is not disabled")
		}
		if !remote && len(List(Wifi(i).RadiusServers)) > 0 {
			v.add(p("radiusServers"), "This network uses the built-in RADIUS server. Choose remote to use these")
		}
		// The program behind the access point can do no more than this.
		if n := slices.IndexFunc(servers, func(s api.RadiusServer) bool { _, err := netip.ParseAddr(s.Address); return err != nil || RadiusTLS(s) }); n >= 0 {
			v.add(p("radiusServers"), "A Wi-Fi network can only ask RADIUS servers with an IP address, over udp. Change %s or choose another", servers[n].Name)
		}
	}
}
