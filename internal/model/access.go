package model

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
)

// AdminUser is the name of the first administrator.
const AdminUser = "admin"

var attributeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)

var userRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// UserName reports whether s can name a user, a group or a token.
func UserName(s string) bool { return userRE.MatchString(s) }

// ObjectName reports whether s can name an object, a zone or a firewall.
func ObjectName(s string) bool { return nameRE.MatchString(s) }

// Rights is what someone may do on the firewall.
type Rights int

const (
	Read      Rights = 1 << iota // look at everything
	Operate                      // change and commit the configuration
	Objects                      // change dynamic objects
	Manage                       // change users and sign-in, and read the audit record
	Metrics                      // read the measurements
	Propose                      // ask for a change that somebody else commits
	Configure                    // change and commit the configuration, and nothing else that Operate allows
)

var roles = []struct {
	role   api.Role
	rights Rights
}{ // highest first
	{api.RoleAdmin, Read | Operate | Objects | Manage | Metrics | Propose | Configure},
	{api.RoleOperator, Read | Operate | Objects | Metrics | Propose | Configure},
	{api.RoleViewer, Read | Metrics},
	{api.RoleUpdater, Objects},
	{api.RoleMetrics, Metrics},
}

// RightsOf returns what a role allows.
func RightsOf(r *api.Role) Rights {
	if r != nil {
		for _, x := range roles {
			if x.role == *r {
				return x.rights
			}
		}
	}
	return 0
}

// RolesWith lists the roles that have any of these rights.
func RolesWith(need Rights) []string {
	var out []string
	for _, x := range roles {
		if x.rights&need != 0 {
			out = append(out, string(x.role))
		}
	}
	return out
}

// RoleFor names the highest role within rights, or returns nil.
func RoleFor(r Rights) *api.Role {
	for _, x := range roles {
		if r&x.rights == x.rights {
			return Ptr(x.role)
		}
	}
	return nil
}

// User finds a user by name.
func User(c Config, name string) (api.User, bool) {
	i := slices.IndexFunc(c.Users, func(u api.User) bool { return u.Name == name })
	if i < 0 {
		return api.User{}, false
	}
	return c.Users[i], true
}

// GroupsOf lists the groups that have user as a member.
func GroupsOf(c Config, user string) []string {
	var out []string
	for _, g := range c.Groups {
		if slices.Contains(List(g.Members), user) {
			out = append(out, g.Name)
		}
	}
	return out
}

// UserRights combines the role of a user with those of groups. The user does
// not have to be in the configuration.
func UserRights(c Config, user string, groups []string) Rights {
	var r Rights
	if u, ok := User(c, user); ok {
		if Off(u) {
			return 0
		}
		r = RightsOf(u.Role)
	}
	for _, g := range c.Groups {
		if slices.Contains(groups, g.Name) {
			r |= RightsOf(g.Role)
		}
	}
	return r
}

// AccessChanged reports whether changes touch who may do what.
func AccessChanged(changes []api.Change) bool {
	return slices.ContainsFunc(changes, func(c api.Change) bool {
		return len(c.Path) > 0 && (accessPath(c.Path) || centralAccess(c.Path) || SendsIncidents(c.Path))
	})
}

// SendsIncidents reports whether a change decides that incidents go to the service
// of the assistant by themselves, which is for administrators as the assistant is.
func SendsIncidents(path []string) bool {
	return len(path) > 1 && path[0] == "incidents" && path[1] == "analysis"
}

// CopyCredentials gives the users in to the passwords, second factors, tokens
// and SSH keys they have in from.
func CopyCredentials(to *Config, from Config) {
	// Somebody who has another name now is still the same user.
	for _, r := range Renames(from, *to) {
		if r.Collection == "users" && r.Shared == "" {
			from = Link(from, to)
			break
		}
	}
	for i := range to.Users {
		if u, ok := User(from, to.Users[i].Name); ok {
			t := &to.Users[i]
			t.Password, t.TwoFactor, t.RecoveryCodes, t.Tokens, t.SshKeys = u.Password, u.TwoFactor, u.RecoveryCodes, u.Tokens, u.SshKeys
		}
	}
}

// NeedsAdmin reports whether no administrator has a password on this firewall.
// Outside services do not count, because they can be down.
func NeedsAdmin(c Config) bool {
	return !slices.ContainsFunc(c.Users, func(u api.User) bool {
		return Str(u.Password) != "" && UserRights(c, u.Name, GroupsOf(c, u.Name))&Manage != 0
	})
}

// Providers lists the outside sign-in services.
func Providers(c Config) []api.Provider {
	if c.SignIn.Providers == nil {
		return nil
	}
	return *c.SignIn.Providers
}

// Directory reports whether p checks passwords typed on this firewall, instead
// of sending the browser elsewhere.
func Directory(p api.Provider) bool {
	return p.Type == api.ProviderTypeLdap || p.Type == api.ProviderTypeRadius
}

// ReservedUser reports whether a name has a meaning of its own.
func ReservedUser(name string) bool {
	return slices.Contains([]string{"root", "system", "file", "unknown"}, name)
}

// Google reports whether p is Google, which has rules of its own.
func Google(p api.Provider) bool {
	return strings.TrimSuffix(Str(p.Issuer), "/") == "https://accounts.google.com"
}

// Microsoft reports whether p is Microsoft 365, which is Entra ID. The tenant
// is empty when the address is not the one of a single directory.
func Microsoft(p api.Provider) (tenant string, ok bool) {
	u, err := url.Parse(Str(p.Issuer))
	if err != nil || !strings.EqualFold(u.Host, "login.microsoftonline.com") {
		return "", false
	}
	if t, rest, _ := strings.Cut(strings.Trim(u.Path, "/"), "/"); guidRE.MatchString(t) && rest == "v2.0" {
		return t, true
	}
	return "", true
}

func webAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

func (v *checker) role(r *api.Role, path []string) {
	if r != nil && RightsOf(r) == 0 {
		v.add(path, "%q is not a role", *r)
	}
}

func (v *checker) access() {
	const rule = "Use up to 64 letters, digits, dots, dashes, underscores and @, starting with a letter or digit"
	c := v.c
	users := keys(v, "users", c.Users, func(u api.User) string { return u.Name }, userRE, rule)
	groups := keys(v, "groups", c.Groups, func(g api.Group) string { return g.Name }, userRE, rule)
	mails := map[string]string{}
	admins := false
	for _, u := range c.Users {
		p := func(f ...string) []string { return append(at("users", u.Name), f...) }
		if ReservedUser(u.Name) {
			v.add(p(), "%q is reserved", u.Name)
		}
		if _, both := groups[u.Name]; both {
			v.add(p(), "A group has the same name")
		}
		v.role(u.Role, p("role"))
		v.end(u.Expires, p("expires"))
		admins = admins || Str(u.Expires) == "" && UserRights(c, u.Name, GroupsOf(c, u.Name))&Manage != 0
		if m := strings.ToLower(Str(u.Email)); m != "" {
			if !strings.Contains(m, "@") {
				v.add(p("email"), "%q is not a mail address", m)
			}
			if other, dup := mails[m]; dup {
				v.add(p("email"), "%s has the same address", other)
			}
			mails[m] = u.Name
		}
		if s := Str(u.Password); s != "" && !passwd.IsHash(s) {
			v.add(p("password"), "Set the password again")
		}
		if s := Str(u.TwoFactor); s != "" {
			if err := passwd.CheckSecret(s); err != nil {
				v.add(p("twoFactor"), "This is not the secret of an authenticator app")
			}
		}
		if u.Tokens == nil {
			continue
		}
		seen := map[string]bool{}
		for _, t := range *u.Tokens {
			tp := func(f string) []string { return p("tokens", t.Name, f) }
			if !userRE.MatchString(t.Name) || seen[t.Name] {
				v.add(tp("name"), "Give each token its own name, of letters, digits, dots and dashes")
			}
			seen[t.Name] = true
			// What signed in with OAuth has no secret of its own.
			if len(Str(t.Hash)) != 64 && (Str(t.Client) == "" || Str(t.Hash) != "") {
				v.add(tp("hash"), "Make API keys with the token command or on the page API keys")
			}
			for _, s := range List(t.Sections) {
				if !slices.ContainsFunc(Sections(), func(x Section) bool { return x.Name == s }) {
					v.add(tp("sections"), "%q is not a part of the configuration that an API key can be limited to", s)
				}
			}
			for _, s := range List(t.Sources) {
				if _, err := ipset.Parse(s); err != nil {
					v.add(tp("sources"), "%q is not an address, a network or an address object", s)
				}
			}
			v.end(t.PreviousUntil, tp("previousUntil"))
			if n := t.RequestsPerMinute; n != nil && (*n < 1 || *n > 100000) {
				v.add(tp("requestsPerMinute"), "Allow 1 to 100000 requests in a minute")
			}
			v.role(t.Role, tp("role"))
			if _, err := time.Parse(time.RFC3339, Str(t.Expires)); err != nil && Str(t.Expires) != "" {
				v.add(tp("expires"), "%q is not a time, such as 2027-12-31T00:00:00Z", *t.Expires)
			}
		}
	}
	for _, g := range c.Groups {
		p := func(f string) []string { return at("groups", g.Name, f) }
		refs(v, users, "user", List(g.Members), p("members"))
		v.role(g.Role, p("role"))
	}
	if len(c.Users) > 0 && !admins {
		v.add(at("users"), "No user is an administrator for good. Give one the role admin, and no end")
	} else if len(Providers(c)) > 0 && NeedsAdmin(c) {
		v.add(at("users"), "Keep an administrator with a password on this firewall, for when outside sign-in services are down")
	}
	v.devices(users)
	v.signIn(groups)
	for _, r := range c.Policies {
		for i, n := range List(r.Users) {
			_, isUser := users[n]
			_, isGroup := groups[n]
			if !isUser && !isGroup {
				v.add(at("policies", r.Name, "users"), "There is no user or group named %q", n)
			}
			if slices.Contains(List(r.Users)[:i], n) {
				v.add(at("policies", r.Name, "users"), "%q is listed twice", n)
			}
		}
	}
}

func (v *checker) devices(users map[string]api.User) {
	keys(v, "devices", v.c.Devices, func(d api.Device) string { return d.Name }, nameRE, nameRule)
	seen := map[string]string{}
	for _, d := range v.c.Devices {
		p := func(f string) []string { return at("devices", d.Name, f) }
		if Str(d.User) != "" {
			ref(v, users, "user", *d.User, p("user"))
		}
		if len(List(d.Macs)) == 0 && len(List(d.Addresses)) == 0 {
			v.add(p("macs"), "Add a hardware address or an IP address")
		}
		once := func(f, k string) {
			if other, dup := seen[k]; dup {
				v.add(p(f), "%s already belongs to %s", k, other)
			}
			seen[k] = d.Name
		}
		for _, m := range List(d.Macs) {
			if mac, err := net.ParseMAC(m); err != nil || len(mac) != 6 {
				v.add(p("macs"), "%q is not a hardware address, such as 00:11:22:33:44:55", m)
			} else {
				once("macs", mac.String())
			}
		}
		for _, a := range List(d.Addresses) {
			if ip, err := netip.ParseAddr(a); err != nil || ip.Zone() != "" || ip.Is4In6() {
				v.add(p("addresses"), "%q is not an IP address", a)
			} else {
				once("addresses", ip.String())
			}
		}
	}
}

func (v *checker) signIn(groups map[string]api.Group) {
	s := v.c.SignIn
	if h := s.SessionHours; h != nil && (*h < 1 || *h > 168) {
		v.add(at("signIn", "sessionHours"), "Use 1 to 168 hours")
	}
	ps := Providers(v.c)
	if u := Str(s.Url); u != "" && !webAddress(u) {
		v.add(at("signIn", "url"), "%q is not an https address", u)
	} else if u == "" && slices.ContainsFunc(ps, func(p api.Provider) bool { return !Directory(p) }) {
		v.add(at("signIn", "url"), "Outside sign-in services need the address of this web interface")
	}
	for i, x := range ps {
		p := func(f string) []string { return at("signIn", "providers", x.Name, f) }
		if !nameRE.MatchString(x.Name) || slices.ContainsFunc(ps[:i], func(o api.Provider) bool { return o.Name == x.Name }) {
			v.add(p("name"), "Give each service its own name. %s", nameRule)
		}
		for _, d := range List(x.Domains) {
			if !HostName(d) {
				v.add(p("domains"), "%q is not a mail domain", d)
			}
		}
		if g := Str(x.DefaultGroup); g != "" {
			ref(v, groups, "group", g, p("defaultGroup"))
			if x.Type == api.ProviderTypeOidc && Google(x) && len(List(x.Domains)) == 0 {
				v.add(p("domains"), "Name your domain. Otherwise everyone with a Google account joins the group")
			}
		}
		switch x.Type {
		case api.ProviderTypeOidc:
			if !webAddress(Str(x.Issuer)) {
				v.add(p("issuer"), "Enter the https address of the service")
			}
			if t, ok := Microsoft(x); ok && t == "" {
				v.add(p("issuer"), "Enter https://login.microsoftonline.com/ID/v2.0, where ID is the directory (tenant) ID of your company. With common or organizations, anyone could sign in who has a Microsoft account")
			}
			if Str(x.ClientId) == "" {
				v.add(p("clientId"), "Enter the client ID the service gave you")
			}
			if Str(x.ClientSecret) == "" {
				v.add(p("clientSecret"), "Enter the client secret the service gave you")
			}
		case api.ProviderTypeSaml:
			if m := Str(x.MetadataUrl); m != "" {
				if !webAddress(m) {
					v.add(p("metadataUrl"), "%q is not an https address", m)
				}
				break
			}
			if Str(x.EntityId) == "" {
				v.add(p("entityId"), "Enter the entity ID, or a metadata address")
			}
			if !webAddress(Str(x.SsoUrl)) {
				v.add(p("ssoUrl"), "Enter the https sign-in address of the service, or a metadata address")
			}
			if _, err := Certificate(Str(x.Certificate)); err != nil {
				v.add(p("certificate"), "Enter the certificate of the service, or a metadata address")
			}
		case api.ProviderTypeLdap:
			if u, err := url.Parse(Str(x.Server)); err != nil || u.Scheme != "ldap" && u.Scheme != "ldaps" || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" {
				v.add(p("server"), "Enter an address such as ldaps://dc1.example.com")
			}
			if Str(x.BaseDn) == "" {
				v.add(p("baseDn"), "Enter where to look for users, such as dc=example,dc=com")
			}
			if a := Str(x.UserAttribute); a != "" && !attributeRE.MatchString(a) {
				v.add(p("userAttribute"), "%q is not the name of an attribute", a)
			}
			if (Str(x.BindUser) == "") != (Str(x.BindPassword) == "") {
				v.add(p("bindPassword"), "Enter both the account and its password, or neither")
			}
			if s := Str(x.Certificate); s != "" {
				if _, err := Certificate(s); err != nil {
					v.add(p("certificate"), "This is not a certificate")
				}
			}
		case api.ProviderTypeRadius:
			host := Str(x.Server)
			if host == "" {
				break // one from the list, see radiusServers
			}
			if h, port, err := net.SplitHostPort(host); err == nil {
				host = h
				if _, _, err := PortRange(port); err != nil {
					host = ""
				}
			}
			if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil && !HostName(host) {
				v.add(p("server"), "Enter the name or address of the server")
			}
			if Str(x.Secret) == "" {
				v.add(p("secret"), "Enter the secret shared with the server")
			}
		default:
			v.add(p("type"), "%q is not a type of service", x.Type)
		}
	}
}

// IsAnyOf reports whether a user is named in names, directly or by a group. A
// disabled user is nobody. groups are those an outside service told.
func IsAnyOf(c Config, names []string, user string, groups []string) bool {
	if u, ok := User(c, user); ok {
		if Off(u) {
			return false
		}
		if slices.Contains(names, user) {
			return true
		}
	}
	return slices.ContainsFunc(slices.Concat(groups, GroupsOf(c, user)), func(g string) bool { return slices.Contains(names, g) })
}
