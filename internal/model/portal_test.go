package model

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// withAPortal is a network with a portal, a website, a screen and an SSH server.
func withAPortal() Config {
	c := network()
	c.Acme = &api.Acme{AcceptTerms: ptr(true)}
	c.Certificates = &[]api.Certificate{{Name: "portal", Domains: []string{"vpn.example.com", "nas.vpn.example.com"}, Challenge: "http", Zone: ptr("outside")}}
	c.Users = append(c.Users, api.User{Name: "anna", TwoFactor: ptr("x")}, api.User{Name: "bert", TwoFactor: ptr("x")})
	c.Groups = append(c.Groups, api.Group{Name: "office", Members: &[]string{"anna"}})
	c.Portal = &api.Portal{Enabled: ptr(true), HostName: ptr("vpn.example.com"), Certificate: ptr("portal"), From: &[]string{"outside"}}
	c.PortalApps = &[]api.PortalApp{
		{Name: "nas", Address: "192.168.1.10", Users: &[]string{"office"}},
		{Name: "desk", Address: "192.168.1.11", Kind: ptr(api.PortalAppKindVnc), Users: &[]string{"bert"}},
	}
	c.SshServers = &[]api.SshServer{{Name: "web", Address: "192.168.1.12", Users: &[]string{"anna"}, Portal: ptr(true)}}
	return c
}

func TestPortalSettings(t *testing.T) {
	app := func(c *Config, i int) *api.PortalApp { return &(*c.PortalApps)[i] }
	for name, x := range map[string]struct {
		change func(c *Config)
		want   string
	}{
		"fine":                    {func(*Config) {}, ""},
		"off":                     {func(c *Config) { c.Portal = nil }, ""},
		"no name":                 {func(c *Config) { c.Portal.HostName = nil }, "portal hostName"},
		"no zone":                 {func(c *Config) { c.Portal.From = nil }, "portal from"},
		"no certificate":          {func(c *Config) { c.Portal.Certificate = nil }, "portal certificate"},
		"certificate of another":  {func(c *Config) { c.Portal.HostName = ptr("other.example.org") }, "portal hostName, portalApps nas hostName"},
		"certificate without app": {func(c *Config) { app(c, 0).HostName = ptr("nas.example.org") }, "portalApps nas hostName"},
		"web interface":           {func(c *Config) { c.SignIn.Url = ptr("https://vpn.example.com") }, "portal hostName"},
		"app named as portal":     {func(c *Config) { app(c, 0).HostName = ptr("vpn.example.com") }, "portalApps nas hostName"},
		"loopback":                {func(c *Config) { app(c, 0).Address = "127.0.0.1" }, "portalApps nas address"},
		"localhost":               {func(c *Config) { app(c, 1).Address = "localhost" }, "portalApps desk address"},
		"the firewall":            {func(c *Config) { app(c, 0).Address = OwnAddresses(*c)[0].String() }, "portalApps nas address"},
		"as IPv4 in IPv6":         {func(c *Config) { app(c, 0).Address = "::ffff:127.0.0.1" }, "portalApps nas address"},
		"path of a screen":        {func(c *Config) { app(c, 1).Path = ptr("/x") }, "portalApps desk path"},
		"NLA of a screen":         {func(c *Config) { app(c, 1).WithoutNla = ptr(true) }, "portalApps desk withoutNla"},
		"files of a website":      {func(c *Config) { app(c, 0).Files = ptr(true) }, "portalApps nas files"},
		"RDP":                     {func(c *Config) { app(c, 1).Kind, app(c, 1).Files = ptr(api.PortalAppKindRdp), ptr(true) }, ""},
		"path of RDP":             {func(c *Config) { app(c, 1).Kind, app(c, 1).Path = ptr(api.PortalAppKindRdp), ptr("/x") }, "portalApps desk path"},
		"files without portal":    {func(c *Config) { s := &(*c.SshServers)[0]; s.Portal, s.PortalFiles = nil, ptr(true) }, "sshServers web portalFiles"},
		"unknown user":            {func(c *Config) { app(c, 0).Users = &[]string{"nobody"} }, "portalApps nas users"},
		"none and more":           {func(c *Config) { c.Users[0].Access = &[]api.Access{"none", "vpn"} }, "users access"},
		"odd title":               {func(c *Config) { c.Portal.Title = ptr(strings.Repeat("x", 61)) }, "portal title"},
	} {
		c := withAPortal()
		x.change(&c)
		var out []string
		for _, p := range Validate(c) {
			switch p.Path[0] {
			case "portal", "portalApps", "publishedServices", "certificates", "sshServers":
				out = append(out, strings.Join(p.Path, " "))
			case "users":
				if p.Path[len(p.Path)-1] == "access" {
					out = append(out, "users access")
				}
			}
		}
		if got := strings.Join(slices.Compact(out), ", "); got != x.want {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
	}
}

func TestPortalIsPublished(t *testing.T) {
	c := Effective(Effective(withAPortal()))
	var got []string
	for _, s := range List(c.PublishedServices) {
		got = append(got, s.Name+" "+strings.Join(List(s.HostNames), ","))
		if !AsksVisitors(s) || s.Mode != api.PublishedServiceModeHttps {
			t.Errorf("%s does not ask for a sign-in", s.Name)
		}
	}
	if want := []string{"portal/- vpn.example.com", "portal/nas nas.vpn.example.com"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	c = withAPortal()
	c.Portal.Enabled = nil
	if s := List(Effective(c).PublishedServices); len(s) != 0 {
		t.Errorf("it is off, but publishes %+v", s)
	}
	for name, want := range map[string]bool{"portal/-": true, "portal/nas": true, "portal/2": false, "portal": false, "portal/": false, "web/nas": false} {
		if OfPortal(name) != want {
			t.Errorf("OfPortal(%q) = %v", name, !want)
		}
	}
}

func TestWhoMayUseWhat(t *testing.T) {
	c := withAPortal()
	enters := func(service, user string) bool {
		e := Effective(c)
		for _, s := range List(e.PublishedServices) {
			if s.Name == service {
				return EntersPortal(e, s, user, nil)
			}
		}
		return false
	}
	check := func(what string, want map[string]bool) {
		t.Helper()
		for k, w := range want {
			user, service, _ := strings.Cut(k, " ")
			if enters("portal/"+service, user) != w {
				t.Errorf("%s: %s = %v", what, k, !w)
			}
		}
	}
	check("no rights given", map[string]bool{"anna -": true, "anna nas": true, "bert -": true, "bert nas": false, "nobody -": false, "admin -": false})
	(*c.PortalApps)[0].Users = nil
	check("an app for nobody", map[string]bool{"anna nas": false, "anna -": true})
	c = withAPortal()
	// A right of a group takes away the others, and one of the user adds to it.
	c.Groups[len(c.Groups)-1].Access = &[]api.Access{api.AccessVpn}
	check("only VPN", map[string]bool{"anna -": false, "anna nas": false, "bert -": true})
	if !MayUse(c, "anna", nil, api.AccessVpn) || MayUse(c, "anna", nil, api.AccessBastion) || !MayUse(c, "bert", nil, api.AccessBastion) {
		t.Error("rights of the group")
	}
	c.Users[slices.IndexFunc(c.Users, func(u api.User) bool { return u.Name == "anna" })].Access = &[]api.Access{api.AccessPortal}
	check("VPN and portal", map[string]bool{"anna -": true, "anna nas": true})
	// Groups of an outside service count as well.
	if MayUse(c, "guest@example.com", []string{"office"}, api.AccessPortal) {
		t.Error("a member of the group that an outside service told")
	}
	if _, ok := User(c, "bert"); !ok || LacksSecondFactor(c, "bert", "") || !LacksSecondFactor(c, "admin", "") {
		t.Error("second factor")
	}
}

func TestPortalSignInPlace(t *testing.T) {
	c := withAPortal()
	c.Portal.Port = ptr(8443)
	e := Effective(c)
	for host, want := range map[string]string{"nas.vpn.example.com:8443": "vpn.example.com:8443", "nas.vpn.example.com": "nas.vpn.example.com", "evil.example": "evil.example", "a:b:c": "a:b:c"} {
		if at, shared := SignInAt(e, host); at != want || shared != (at != host) {
			t.Errorf("%s: %s %v", host, at, shared)
		}
	}
	if !Forbidden(c, netip.MustParseAddr("::ffff:127.0.0.1")) || Forbidden(c, netip.MustParseAddr("192.168.1.10")) {
		t.Error("forbidden addresses")
	}
}
