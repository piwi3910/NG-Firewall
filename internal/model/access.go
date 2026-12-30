package model

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/passwd"
)

// AdminUser is the name of the first administrator.
const AdminUser = "admin"

var userRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// Rights is what someone may do on the firewall.
type Rights int

const (
	Read    Rights = 1 << iota // look at everything
	Operate                    // change and commit the configuration
	Objects                    // change dynamic objects
	Manage                     // change users and sign-in, and read the audit record
)

var roles = []struct {
	role   api.Role
	rights Rights
}{ // highest first
	{api.Admin, Read | Operate | Objects | Manage},
	{api.Operator, Read | Operate | Objects},
	{api.Viewer, Read},
	{api.Updater, Objects},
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
		if Bool(u.Disabled) {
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
		return len(c.Path) > 0 && slices.Contains([]string{"users", "groups", "signIn"}, c.Path[0])
	})
}

// CopyCredentials gives the users in to the passwords, second factors and
// tokens they have in from.
func CopyCredentials(to *Config, from Config) {
	for i := range to.Users {
		if u, ok := User(from, to.Users[i].Name); ok {
			t := &to.Users[i]
			t.Password, t.TwoFactor, t.RecoveryCodes, t.Tokens = u.Password, u.TwoFactor, u.RecoveryCodes, u.Tokens
		}
	}
}

// NeedsAdmin reports whether nobody can sign in as an administrator yet.
func NeedsAdmin(c Config) bool {
	outside := slices.ContainsFunc(Providers(c), func(p api.Provider) bool { return !Bool(p.Disabled) })
	for _, u := range c.Users {
		if UserRights(c, u.Name, GroupsOf(c, u.Name))&Manage != 0 && (Str(u.Password) != "" || (outside && Str(u.Email) != "")) {
			return false
		}
	}
	return !outside || !slices.ContainsFunc(c.Groups, func(g api.Group) bool {
		used := len(List(g.External)) > 0 || slices.ContainsFunc(Providers(c), func(p api.Provider) bool { return Str(p.DefaultGroup) == g.Name })
		return RightsOf(g.Role)&Manage != 0 && used
	})
}

// Providers lists the outside sign-in services.
func Providers(c Config) []api.Provider {
	if c.SignIn.Providers == nil {
		return nil
	}
	return *c.SignIn.Providers
}

// Google reports whether p is Google, which has rules of its own.
func Google(p api.Provider) bool {
	return strings.TrimSuffix(Str(p.Issuer), "/") == "https://accounts.google.com"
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
		if slices.Contains([]string{"root", "system", "file"}, u.Name) {
			v.add(p(), "%q is reserved", u.Name)
		}
		if _, both := groups[u.Name]; both {
			v.add(p(), "A group has the same name")
		}
		v.role(u.Role, p("role"))
		admins = admins || UserRights(c, u.Name, GroupsOf(c, u.Name))&Manage != 0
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
			if len(Str(t.Hash)) != 64 {
				v.add(tp("hash"), "Make tokens with the token command or on the account page")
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
		admins = admins || (RightsOf(g.Role)&Manage != 0 && len(Providers(c)) > 0)
	}
	if len(c.Users) > 0 && !admins {
		v.add(at("users"), "No user is an administrator. Give one the role admin")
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
	} else if u == "" && len(ps) > 0 {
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
			if x.Type == api.Oidc && Google(x) && len(List(x.Domains)) == 0 {
				v.add(p("domains"), "Name your domain. Otherwise everyone with a Google account joins the group")
			}
		}
		switch x.Type {
		case api.Oidc:
			if !webAddress(Str(x.Issuer)) {
				v.add(p("issuer"), "Enter the https address of the service")
			}
			if Str(x.ClientId) == "" {
				v.add(p("clientId"), "Enter the client ID the service gave you")
			}
			if Str(x.ClientSecret) == "" {
				v.add(p("clientSecret"), "Enter the client secret the service gave you")
			}
		case api.Saml:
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
		default:
			v.add(p("type"), "%q is not a type of service", x.Type)
		}
	}
}
