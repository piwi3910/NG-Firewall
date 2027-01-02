package auth

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// ldapService is a small directory. It knows bind names with their passwords,
// and the answer to each filter.
func ldapService(t *testing.T, passwords map[string]string, found map[string][]ldap.Entry) (address, cert string) {
	t.Helper()
	web := httptest.NewUnstartedServer(nil)
	web.StartTLS()
	t.Cleanup(web.Close)
	l, err := tls.Listen("tcp", "127.0.0.1:0", web.TLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		for {
			q, err := ber.ReadPacket(c)
			if err != nil || len(q.Children) < 2 {
				return
			}
			op := q.Children[1]
			send := func(tag ber.Tag, fill func(p *ber.Packet)) {
				m := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, q.Children[0].Value, ""))
				p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
				fill(p)
				m.AppendChild(p)
				_, _ = c.Write(m.Bytes())
			}
			str := func(s string) *ber.Packet {
				return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
			}
			done := func(tag ber.Tag, code int) {
				send(tag, func(p *ber.Packet) {
					p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
					p.AppendChild(str(""))
					p.AppendChild(str(""))
				})
			}
			switch op.Tag {
			case ldap.ApplicationBindRequest:
				code := ldap.LDAPResultInvalidCredentials
				if want, ok := passwords[op.Children[1].Data.String()]; ok && want == op.Children[2].Data.String() {
					code = ldap.LDAPResultSuccess
				}
				done(ldap.ApplicationBindResponse, code)
			case ldap.ApplicationSearchRequest:
				f, _ := ldap.DecompileFilter(op.Children[6])
				for _, e := range found[f] {
					send(ldap.ApplicationSearchResultEntry, func(p *ber.Packet) {
						p.AppendChild(str(e.DN))
						all := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
						for _, a := range e.Attributes {
							one := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
							one.AppendChild(str(a.Name))
							set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
							for _, v := range a.Values {
								set.AppendChild(str(v))
							}
							one.AppendChild(set)
							all.AppendChild(one)
						}
						p.AppendChild(all)
					})
				}
				done(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess)
			default:
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return "ldaps://" + l.Addr().String(), base64.StdEncoding.EncodeToString(web.Certificate().Raw)
}

func entry(dn string, attrs map[string][]string) ldap.Entry { return *ldap.NewEntry(dn, attrs) }

type attempt struct {
	name, password string
	want           error
	user           string
	groups         []string
}

func (x attempt) check(t *testing.T, a *Auth) {
	t.Helper()
	l, err := a.Check("192.0.2.1", x.name, x.password, "")
	if !errors.Is(err, x.want) || x.want == nil && err != nil {
		t.Errorf("%s: got error %v, want %v", x.name, err, x.want)
	}
	if err == nil && (l.User != x.user || !slices.Equal(l.Groups, x.groups)) {
		t.Errorf("%s: got %+v, want %s with %v", x.name, l, x.user, x.groups)
	}
	a.mu.Lock()
	clear(a.failed)
	a.mu.Unlock()
}

func TestActiveDirectory(t *testing.T) {
	user := func(login string) string {
		return "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=" + login + ")(userPrincipalName=" + login + ")))"
	}
	in := func(dn string) string { return "(member:1.2.840.113556.1.4.1941:=" + dn + ")" }
	person := func(name string) ldap.Entry {
		return entry("cn="+name+",dc=x", map[string][]string{"sAMAccountName": {name}})
	}
	address, cert := ldapService(t,
		map[string]string{"svc": "svc password", "cn=Ann,dc=x": "ann pw", "cn=pascal,dc=x": "p pw", "cn=admin,dc=x": "evil", "cn=family,dc=x": "f pw", "cn=out,dc=x": "o pw"},
		map[string][]ldap.Entry{
			"(objectClass=*)": {entry("", map[string][]string{"supportedCapabilities": {activeDirectory}})},
			user("ann"):       {person("Ann")}, user("ann@x"): {person("Ann")}, user("pascal"): {person("pascal")},
			user("admin"): {person("admin")}, user("family"): {person("family")}, user("out"): {person("out")},
			user("two"):          {person("Ann"), person("pascal")},
			in("cn=Ann,dc=x"):    {entry("cn=Helpers,dc=x", map[string][]string{"sAMAccountName": {"IT"}})},
			in("cn=family,dc=x"): {entry("cn=Helpers,dc=x", map[string][]string{"sAMAccountName": {"IT"}})},
			// The cn of a group says nothing, since anyone who runs a part of the
			// directory can use it again.
			in("cn=out,dc=x"): {entry("cn=IT,ou=mine,dc=x", map[string][]string{"sAMAccountName": {"mine"}, "cn": {"IT"}})},
		})
	p := api.Provider{Name: "ad", Type: api.ProviderTypeLdap, Server: &address, Certificate: &cert, BaseDn: model.Ptr("dc=x"), BindUser: model.Ptr("svc"), BindPassword: model.Ptr("svc password")}
	a := start(t, p, func(c *model.Config) { c.SignIn.Url = nil })
	for _, x := range []attempt{
		{"ann", "ann pw", nil, "ann", []string{"helpers"}},
		{"ann@x", "ann pw", nil, "ann", []string{"helpers"}},
		{"ann", "wrong", ErrWrong, "", nil},
		{"ann", "", ErrWrong, "", nil},
		{"nobody", "ann pw", ErrWrong, "", nil},
		{"two", "ann pw", ErrWrong, "", nil},
		{"*", "ann pw", ErrWrong, "", nil},
		{"pascal", "p pw", nil, "pascal", nil},
		{"admin", "evil", ErrWrong, "", nil},       // has a password here
		{"Admin", "evil", ErrWrong, "", nil},       // the same user
		{"family", "f pw", ErrNotAllowed, "", nil}, // the name of a group
		{"out", "o pw", ErrNotAllowed, "", nil},
		{"admin", "long enough pw", nil, "admin", nil},
	} {
		x.check(t, a)
	}

	// The session has the rights of the groups, until somebody gets the name.
	l, err := a.Check("192.0.2.1", "ann", "ann pw", "")
	if err != nil {
		t.Fatal(err)
	}
	token, _ := a.Open("192.0.2.1", l)
	if who, ok := a.Lookup(token); !ok || who.Provider != "ad" || who.Account || who.Rights != model.RightsOf(model.Ptr(api.RoleViewer)) {
		t.Errorf("session: %+v %v", who, ok)
	}
	if err := a.engine.EditUsers(func(us *[]api.User) error {
		*us = append(*us, api.User{Name: "ann", Role: model.Ptr(api.RoleAdmin), Password: &hash})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Lookup(token); ok {
		t.Error("the session of an outside user became one of a new user here")
	}
	if len(a.Options()) != 0 {
		t.Error("a directory is not a button on the sign-in page")
	}

	// A certificate of somebody else, or no answer, is not a wrong password.
	for name, change := range map[string]func(p *api.Provider){
		"certificate": func(p *api.Provider) { p.Certificate = nil },
		"address":     func(p *api.Provider) { p.Server = model.Ptr("ldaps://127.0.0.1:1") },
		"account":     func(p *api.Provider) { p.BindPassword = model.Ptr("old") },
	} {
		q := p
		change(&q)
		a := start(t, q, nil)
		for range maxFailures + 1 {
			if _, err := a.Check("192.0.2.1", "ann", "ann pw", ""); !errors.Is(err, ErrDirectory) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if _, err := a.Check("192.0.2.1", "admin", "long enough pw", ""); err != nil {
			t.Errorf("%s keeps the local administrator out: %v", name, err)
		}
	}
}

func TestRADIUS(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	secret := []byte("shared")
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := radius.Parse(buf[:n], secret)
			if err != nil {
				continue
			}
			at, ok := signature(buf[:n])
			name := rfc2865.UserName_GetString(q)
			r := q.Response(radius.CodeAccessReject)
			if ok && string(sign(buf[:n], secret, at)) == string(buf[at:at+16]) && rfc2865.UserPassword_GetString(q) == "right one" {
				r.Code = radius.CodeAccessAccept
				_ = rfc2865.FilterID_AddString(r, "it")
			}
			if name != "unsigned" {
				// The Message-Authenticator covers the authenticator of the request.
				_ = rfc2869.MessageAuthenticator_Set(r, make([]byte, 16))
				wire, _ := r.MarshalBinary()
				at, _ := signature(wire)
				sum := sign(wire, secret, at)
				if name == "forged" {
					sum[0]++
				}
				_ = rfc2869.MessageAuthenticator_Set(r, sum)
			}
			wire, _ := r.Encode()
			_, _ = conn.WriteTo(wire, from)
		}
	}()
	p := api.Provider{Name: "nas", Type: api.ProviderTypeRadius, Server: model.Ptr(conn.LocalAddr().String()), Secret: model.Ptr("shared")}
	a := start(t, p, nil)
	for _, x := range []attempt{
		{"Bob", "right one", nil, "bob", []string{"helpers"}},
		{"bob", "wrong one", ErrWrong, "", nil},
		{"bob", strings.Repeat("x", 200), ErrWrong, "", nil},
		{"admin", "right one", ErrWrong, "", nil},
	} {
		x.check(t, a)
	}
	for _, name := range []string{"unsigned", "forged", "secret"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			q := p
			if name == "secret" {
				q.Secret = model.Ptr("other")
			}
			attempt{name, "right one", ErrDirectory, "", nil}.check(t, start(t, q, nil))
		})
	}
}
