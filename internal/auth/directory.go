package auth

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2869"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const directoryTime = 8 * time.Second

// ErrDirectory is returned when a password could not be checked.
var ErrDirectory = errors.New("a sign-in service does not answer. Users with a password on this firewall can still sign in")

// Login is someone who proved who they are.
type Login struct {
	User string
	// Provider is the outside service that checked the password, if any.
	Provider string
	// Groups are those of this configuration that the service adds.
	Groups []string
}

// account is what a directory says about a user.
type account struct {
	name   string
	groups []string
}

// directories asks the LDAP and RADIUS services in their order. Only names
// without a password on this firewall get here.
// wrong says whether one of them knew that the password is not right.
func (a *Auth) directories(name, password string) (l Login, wrong bool, err error) {
	c := a.engine.View()
	out := ErrWrong
	if name == "" || password == "" || len(name) > 256 || len(password) > 256 {
		return l, true, out
	}
	for _, p := range model.Providers(c) {
		if model.Bool(p.Disabled) || !model.Directory(p) {
			continue
		}
		limit := directoryTime
		var servers []api.RadiusServer
		if p.Type == api.ProviderTypeRadius && model.Str(p.Server) == "" {
			servers, limit = model.SignInServers(c, p), remoteTime
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		var who account
		var err error
		if p.Type == api.ProviderTypeLdap {
			who, err = askLDAP(ctx, p, name, password)
		} else if model.Str(p.Server) == "" {
			who, err = a.askServers(ctx, c, servers, name, password)
		} else {
			who, err = askRADIUS(ctx, radiusAt{address: model.Str(p.Server), secret: model.Str(p.Secret)}, c.System.Hostname, name, password)
		}
		cancel()
		if errors.Is(err, ErrWrong) {
			wrong = true
			continue
		}
		if err != nil {
			slog.Warn("sign-in service does not work", "service", p.Name, "error", err)
			out = ErrDirectory
			continue
		}
		l, err = admit(c, p, who)
		return l, err != nil, err
	}
	return l, wrong, out
}

// admit decides whether a user of a directory may sign in, and as whom.
func admit(c model.Config, p api.Provider, who account) (Login, error) {
	l := Login{User: strings.ToLower(who.name), Provider: p.Name}
	for _, u := range c.Users {
		if strings.EqualFold(u.Name, who.name) {
			// A password on this firewall is the only way in for its user, so
			// that nobody becomes that user by taking the name elsewhere.
			if model.Str(u.Password) != "" {
				return Login{}, ErrWrong
			}
			l.User = u.Name
		}
	}
	_, known := model.User(c, l.User)
	if !known && (!model.UserName(l.User) || model.ReservedUser(l.User) ||
		slices.ContainsFunc(c.Groups, func(g api.Group) bool { return strings.EqualFold(g.Name, l.User) })) {
		return Login{}, ErrNotAllowed
	}
	if g := model.Str(p.DefaultGroup); g != "" {
		l.Groups = append(l.Groups, g)
	}
	for _, g := range c.Groups {
		if slices.ContainsFunc(model.List(g.External), func(x string) bool {
			return slices.ContainsFunc(who.groups, func(y string) bool { return strings.EqualFold(x, y) })
		}) && !slices.Contains(l.Groups, g.Name) {
			l.Groups = append(l.Groups, g.Name)
		}
	}
	if !known && len(l.Groups) == 0 {
		return Login{}, ErrNotAllowed
	}
	return l, nil
}

// ---- LDAP and Active Directory ----

const (
	activeDirectory = "1.2.840.113556.1.4.800"
	inChain         = "1.2.840.113556.1.4.1941" // also groups in groups
)

func connectLDAP(ctx context.Context, p api.Provider) (*ldap.Conn, error) {
	u, err := url.Parse(model.Str(p.Server))
	if err != nil {
		return nil, err
	}
	conf, err := trusting(u.Hostname(), model.Str(p.Certificate))
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	if end, ok := ctx.Deadline(); ok {
		dialer.Deadline = end
	}
	conn, err := ldap.DialURL(u.String(), ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(conf))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(directoryTime)
	if u.Scheme != "ldaps" {
		// Never send a password in the clear.
		if err := conn.StartTLS(conf); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("starting TLS: %w", err)
		}
	}
	return conn, nil
}

// trusting makes the settings to reach host over TLS. Without the certificate of an
// authority, the public ones count.
func trusting(host, authority string) (*tls.Config, error) {
	conf := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if authority == "" {
		return conf, nil
	}
	b64, err := model.Certificate(authority)
	if err != nil {
		return nil, err
	}
	der, _ := base64.StdEncoding.DecodeString(b64)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	conf.RootCAs = x509.NewCertPool()
	conf.RootCAs.AddCert(cert)
	return conf, nil
}

func askLDAP(ctx context.Context, p api.Provider, name, password string) (account, error) {
	conn, err := connectLDAP(ctx, p)
	if err != nil {
		return account{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if user := model.Str(p.BindUser); user != "" {
		if err := conn.Bind(user, model.Str(p.BindPassword)); err != nil {
			return account{}, fmt.Errorf("signing in as %s: %w", user, err)
		}
	}
	find := func(base string, scope, limit int, filter string, attrs ...string) ([]*ldap.Entry, error) {
		r, err := conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, limit, int(directoryTime.Seconds()), false, filter, attrs, nil))
		if err != nil {
			return nil, err
		}
		return r.Entries, nil
	}
	root, err := find("", ldap.ScopeBaseObject, 0, "(objectClass=*)", "supportedCapabilities")
	ad := err == nil && len(root) == 1 && slices.Contains(root[0].GetAttributeValues("supportedCapabilities"), activeDirectory)

	attr := model.Str(p.UserAttribute)
	if attr == "" {
		attr = "uid"
		if ad {
			attr = "sAMAccountName"
		}
	}
	esc := ldap.EscapeFilter(name)
	filter := fmt.Sprintf("(%s=%s)", attr, esc)
	if ad {
		filter = fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(|%s(userPrincipalName=%s)))", filter, esc)
	}
	base := model.Str(p.BaseDn)
	users, err := find(base, ldap.ScopeWholeSubtree, 2, filter, attr)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) || err == nil && len(users) != 1 {
		return account{}, ErrWrong
	}
	if err != nil {
		return account{}, fmt.Errorf("looking for the user: %w", err)
	}
	u := users[0]
	who := account{name: u.GetEqualFoldAttributeValue(attr)}
	if who.name == "" || u.DN == "" {
		return account{}, fmt.Errorf("the user has no %s", attr)
	}

	// The name of a group: unique in Active Directory, elsewhere only its DN is.
	dn := ldap.EscapeFilter(u.DN)
	filter, title := fmt.Sprintf("(|(member=%s)(uniqueMember=%s)(memberUid=%s))", dn, dn, ldap.EscapeFilter(who.name)), "cn"
	if ad {
		filter, title = fmt.Sprintf("(member:%s:=%s)", inChain, dn), "sAMAccountName"
	}
	groups, err := find(base, ldap.ScopeWholeSubtree, 0, filter, title)
	if err != nil {
		return account{}, fmt.Errorf("looking for groups: %w", err)
	}
	for _, g := range groups {
		who.groups = append(who.groups, g.DN)
		who.groups = append(who.groups, g.GetEqualFoldAttributeValues(title)...)
	}

	if err := conn.Bind(u.DN, password); err != nil {
		// Also the answer for accounts that are locked or have expired.
		if ldap.IsErrorAnyOf(err, ldap.LDAPResultInvalidCredentials, ldap.LDAPResultInappropriateAuthentication) {
			return account{}, ErrWrong
		}
		return account{}, fmt.Errorf("checking the password: %w", err)
	}
	return who, nil
}

// ---- RADIUS ----

// sign fills in the Message-Authenticator of an encoded packet, or computes
// what it should be.
func sign(wire, secret []byte, at int) []byte {
	b := slices.Clone(wire)
	clear(b[at : at+16])
	h := hmac.New(md5.New, secret)
	h.Write(b)
	return h.Sum(nil)
}

// signature finds the value of the Message-Authenticator in a packet.
func signature(wire []byte) (at int, ok bool) {
	for i := 20; i+2 <= len(wire); i += int(wire[i+1]) {
		if wire[i+1] < 2 {
			return 0, false
		}
		if wire[i] == byte(rfc2869.MessageAuthenticator_Type) && wire[i+1] == 18 && i+18 <= len(wire) {
			return i + 2, true
		}
	}
	return 0, false
}

// radiusAt is where a RADIUS server is. With tls it speaks RadSec.
type radiusAt struct {
	address, secret string
	tls             *tls.Config
}

func askRADIUS(ctx context.Context, at radiusAt, host, name, password string) (account, error) {
	secret := []byte(at.secret)
	q := radius.New(radius.CodeAccessRequest, secret)
	if err := errors.Join(
		rfc2869.MessageAuthenticator_Set(q, make([]byte, 16)),
		rfc2865.UserName_SetString(q, name),
		rfc2865.UserPassword_SetString(q, password),
		rfc2865.NASIdentifier_SetString(q, host),
	); err != nil {
		return account{}, ErrWrong // the name or password is too long
	}
	wire, err := q.Encode()
	if err != nil {
		return account{}, err
	}
	mark, _ := signature(wire)
	copy(wire[mark:], sign(wire, secret, mark))
	if at.tls != nil {
		return askRadSec(ctx, at, wire, name)
	}

	server := at.address
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(strings.Trim(server, "[]"), "1812")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", server)
	if err != nil {
		return account{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	buf := make([]byte, radius.MaxPacketLength)
	problem := errors.New("no answer")
	for ctx.Err() == nil {
		if _, err := conn.Write(wire); err != nil {
			return account{}, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break // send it again
				}
				if ctx.Err() != nil {
					return account{}, problem
				}
				return account{}, err
			}
			r, err := answer(buf[:n], wire, secret)
			if err != nil {
				problem = err // perhaps forged, so the real one can still come
				continue
			}
			if who, err, ok := verdict(r, name); ok {
				return who, err
			}
		}
	}
	return account{}, problem
}

// verdict reads an answer to the sign-in of name. ok is false for one of another kind.
func verdict(r *radius.Packet, name string) (who account, err error, ok bool) {
	switch r.Code {
	case radius.CodeAccessAccept:
		who.name = name
		if s := rfc2865.UserName_GetString(r); s != "" {
			who.name = s
		}
		ids, _ := rfc2865.FilterID_GetStrings(r)
		classes, _ := rfc2865.Class_GetStrings(r)
		who.groups = append(ids, classes...)
		return who, nil, true
	case radius.CodeAccessReject:
		return who, ErrWrong, true
	case radius.CodeAccessChallenge:
		return who, errors.New("the service asks a second question, which is not supported"), true
	}
	return who, nil, false
}

// answer checks that a packet answers request and comes from a server that
// knows the secret. Without a Message-Authenticator, somebody on the way could
// turn a refusal into an acceptance (CVE-2024-3596).
func answer(wire, request, secret []byte) (*radius.Packet, error) {
	r, err := radius.Parse(wire, secret)
	if err != nil {
		return nil, err
	}
	wire = wire[:int(wire[2])<<8|int(wire[3])]
	if wire[1] != request[1] || !radius.IsAuthenticResponse(wire, request, secret) {
		return nil, errors.New("an answer does not fit the shared secret")
	}
	at, ok := signature(wire)
	if !ok {
		return nil, errors.New("the answer has no Message-Authenticator. Update the RADIUS server or turn it on there")
	}
	signed := slices.Clone(wire)
	copy(signed[4:20], request[4:20])
	if !hmac.Equal(sign(signed, secret, at), wire[at:at+16]) {
		return nil, errors.New("an answer has a wrong Message-Authenticator")
	}
	return r, nil
}
