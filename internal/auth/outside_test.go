package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

type nothing struct{}

func (nothing) Check(context.Context, render.Rendered) error       { return nil }
func (nothing) Rules(context.Context, render.Rendered) error       { return nil }
func (nothing) Apply(context.Context, render.Rendered) error       { return nil }
func (nothing) ApplyFiles(context.Context, render.Rendered) error  { return nil }
func (nothing) Elements(context.Context, string) ([]string, error) { return nil, nil }
func (nothing) UpdateSets(context.Context, string) error           { return nil }

var hash, _ = passwd.Hash("long enough pw")

func start(t *testing.T, p api.Provider, change func(c *model.Config)) *Auth {
	t.Helper()
	e, err := engine.Open(t.TempDir(), nothing{}, func() model.Config {
		c := engine.FirstConfig([]string{"a0", "b0"})
		c.Users[0].Password = &hash
		c.Users = append(c.Users, api.User{Name: "pascal", Role: model.Ptr(api.RoleOperator), Email: model.Ptr("Pascal@example.com")},
			api.User{Name: "late", Email: model.Ptr("late@example.com"), Expires: model.Ptr("2026-01-01T00:00:00Z")})
		c.Groups = []api.Group{{Name: "family"}, {Name: "helpers", Role: model.Ptr(api.RoleViewer), External: &[]string{"it"}}}
		c.SignIn.Url = model.Ptr("https://fw.example.com")
		c.SignIn.Providers = &[]api.Provider{p}
		if change != nil {
			change(&c)
		}
		if ps := model.Validate(c); len(ps) > 0 {
			t.Fatalf("problems: %+v", ps)
		}
		return c
	})
	if err != nil {
		t.Fatal(err)
	}
	return New(e)
}

var signer, _ = rsa.GenerateKey(rand.Reader, 2048)

// oidcService is an OpenID Connect service that says claims about everyone.
func oidcService(t *testing.T, claims map[string]any) *httptest.Server {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	mux := http.NewServeMux()
	s := httptest.NewTLSServer(mux)
	t.Cleanup(s.Close)
	answer := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"issuer": s.URL, "authorization_endpoint": s.URL + "/auth", "token_endpoint": s.URL + "/token", "jwks_uri": s.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"keys": []any{map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k", "n": b64(signer.N.Bytes()), "e": b64(big.NewInt(int64(signer.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		// The code of this service is the nonce and the PKCE challenge.
		nonce, challenge, _ := strings.Cut(r.FormValue("code"), "|")
		h := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if b64(h[:]) != challenge {
			http.Error(w, `{"error":"invalid_grant"}`, 400)
			return
		}
		body := map[string]any{"iss": s.URL, "aud": "fw", "sub": "1", "nonce": nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
		for k, v := range claims {
			body[k] = v
		}
		b, _ := json.Marshal(body)
		msg := b64([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + b64(b)
		d := sha256.Sum256([]byte(msg))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, d[:])
		answer(w, map[string]any{"access_token": "x", "token_type": "Bearer", "id_token": msg + "." + b64(sig)})
	})
	return s
}

func reason(err error) string {
	var r *Refused
	if errors.As(err, &r) {
		return r.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func TestOIDC(t *testing.T) {
	verified := func(email string, more ...any) map[string]any {
		m := map[string]any{"email": email, "email_verified": true}
		for i := 0; i < len(more); i += 2 {
			m[more[i].(string)] = more[i+1]
		}
		return m
	}
	family := func(p *api.Provider) { p.DefaultGroup = model.Ptr("family") }
	domain := func(p *api.Provider) { p.DefaultGroup = model.Ptr("family"); p.Domains = &[]string{"example.com"} }
	for name, c := range map[string]struct {
		claims map[string]any
		change func(p *api.Provider)
		user   string
		rights model.Rights
		reason string
	}{
		"a user by address":          {claims: verified("pascal@example.com"), user: "pascal", rights: model.RightsOf(model.Ptr(api.RoleOperator))},
		"a user whose time is over":  {claims: verified("late@example.com"), reason: "not-allowed"},
		"a stranger":                 {claims: verified("eve@example.com"), reason: "not-allowed"},
		"a group of the service":     {claims: verified("ann@example.com", "groups", []string{"it"}), user: "ann@example.com", rights: model.RightsOf(model.Ptr(api.RoleViewer))},
		"another group":              {claims: verified("ann@example.com", "groups", []string{"sales"}), reason: "not-allowed"},
		"everyone":                   {claims: verified("ann@example.com"), change: family, user: "ann@example.com"},
		"everyone of a domain":       {claims: verified("ann@example.com"), change: domain, user: "ann@example.com"},
		"another domain":             {claims: verified("ann@other.com"), change: domain, reason: "not-allowed"},
		"a domain that looks alike":  {claims: verified("ann@evil-example.com"), change: domain, reason: "not-allowed"},
		"an unverified address":      {claims: map[string]any{"email": "pascal@example.com", "email_verified": false}, reason: "no-email"},
		"an address without a word":  {claims: map[string]any{"email": "pascal@example.com"}, reason: "no-email"},
		"a trusted service":          {claims: map[string]any{"email": "pascal@example.com"}, change: func(p *api.Provider) { p.TrustEmail = model.Ptr(true) }, user: "pascal", rights: model.RightsOf(model.Ptr(api.RoleOperator))},
		"a token for someone else":   {claims: verified("pascal@example.com", "aud", "other"), reason: "failed"},
		"a token of another sign-in": {claims: verified("pascal@example.com", "nonce", "other"), reason: "failed"},
		"an old token":               {claims: verified("pascal@example.com", "exp", 1000), reason: "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := oidcService(t, c.claims)
			p := api.Provider{Name: "test", Type: api.ProviderTypeOidc, Issuer: &srv.URL, ClientId: model.Ptr("fw"), ClientSecret: model.Ptr("s")}
			if c.change != nil {
				c.change(&p)
			}
			a := start(t, p, nil)
			a.outside.client = srv.Client()
			to, cookie, _, err := a.Start(t.Context(), "test")
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(to)
			q := u.Query()
			if q.Get("redirect_uri") != "https://fw.example.com/api/v1/sign-in/test/callback" {
				t.Errorf("redirect %s", q.Get("redirect_uri"))
			}
			back := url.Values{"state": {q.Get("state")}, "code": {q.Get("nonce") + "|" + q.Get("code_challenge")}}
			if _, _, _, err := a.FinishOIDC(t.Context(), "test", "192.0.2.1", "other browser", back); reason(err) != "expired" {
				t.Errorf("another browser finished: %v", err)
			}
			user, token, _, err := a.FinishOIDC(t.Context(), "test", "192.0.2.1", cookie, back)
			if reason(err) != c.reason {
				t.Fatalf("got %v, want %q", err, c.reason)
			}
			if _, _, _, err := a.FinishOIDC(t.Context(), "test", "192.0.2.1", cookie, back); reason(err) != "expired" {
				t.Errorf("worked twice: %v", err)
			}
			if c.reason != "" {
				return
			}
			who, ok := a.Lookup(token)
			if !ok || user != c.user || who.Name != c.user || who.Rights != c.rights {
				t.Errorf("signed in as %+v", who)
			}
		})
	}
}

func TestGoogleAccounts(t *testing.T) {
	p := api.Provider{Issuer: model.Ptr("https://accounts.google.com")}
	for email, c := range map[string]struct {
		hd string
		ok bool
	}{
		"a@example.com": {"example.com", true}, "b@example.com": {"", false}, "c@gmail.com": {"", true},
	} {
		claims := map[string]any{"email": email, "email_verified": true}
		if c.hd != "" {
			claims["hd"] = c.hd
		}
		if _, err := readClaims(p, claims); (err == nil) != c.ok {
			t.Errorf("%s: %v", email, err)
		}
	}
}

func TestMicrosoftAccounts(t *testing.T) {
	const tenant = "0f5e9a3c-1111-4222-8333-444455556666"
	p := api.Provider{Issuer: model.Ptr("https://login.microsoftonline.com/" + tenant + "/v2.0")}
	for name, c := range map[string]struct {
		claims map[string]any
		email  string
	}{
		"with a mailbox":     {map[string]any{"tid": tenant, "email": "Anna@example.com", "preferred_username": "anna@corp.example.com"}, "anna@example.com"},
		"without a mailbox":  {map[string]any{"tid": tenant, "preferred_username": "anna@corp.example.com"}, "anna@corp.example.com"},
		"another directory":  {map[string]any{"tid": "0f5e9a3c-1111-4222-8333-000000000000", "email": "anna@example.com"}, ""},
		"no directory":       {map[string]any{"email": "anna@example.com"}, ""},
		"an unproven domain": {map[string]any{"tid": tenant, "email": "anna@example.com", "xms_edov": false}, ""},
		"a proven domain":    {map[string]any{"tid": tenant, "email": "anna@example.com", "xms_edov": "1"}, "anna@example.com"},
	} {
		c.claims["groups"] = []any{"9d1c"}
		if who, err := readClaims(p, c.claims); (err == nil) != (c.email != "") || err == nil && (who.email != c.email || len(who.groups) != 1) {
			t.Errorf("%s: %+v %v", name, who, err)
		}
	}
	// Everybody with a Microsoft account must not get in.
	c := engine.FirstConfig([]string{"a0", "b0"})
	for issuer, ok := range map[string]bool{*p.Issuer: true, "https://login.microsoftonline.com/common/v2.0": false, "https://login.microsoftonline.com/organizations/v2.0": false, "https://login.microsoftonline.com/" + tenant: false} {
		c.SignIn.Url = model.Ptr("https://fw.example.com")
		c.SignIn.Providers = &[]api.Provider{{Name: "ms", Type: api.ProviderTypeOidc, Issuer: &issuer, ClientId: model.Ptr("x"), ClientSecret: model.Ptr("y")}}
		found := false
		for _, x := range model.Validate(c) {
			found = found || strings.Contains(strings.Join(x.Path, "/"), "issuer")
		}
		if found == ok {
			t.Errorf("%s: problem %v", issuer, found)
		}
	}
}

type spFor struct{ sp *saml.EntityDescriptor }

func (s spFor) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return s.sp, nil
}

func TestSAML(t *testing.T) {
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	p := api.Provider{Name: "corp", Type: api.ProviderTypeSaml, EntityId: model.Ptr("https://idp.example.com/meta"), SsoUrl: model.Ptr("https://idp.example.com/sso"), Certificate: model.Ptr(base64.StdEncoding.EncodeToString(der))}
	for name, c := range map[string]struct {
		key    *rsa.PrivateKey
		email  string
		groups []string
		user   string
		reason string
	}{
		"a user":            {key: signer, email: "pascal@example.com", user: "pascal"},
		"a group":           {key: signer, email: "ann@example.com", groups: []string{"it"}, user: "ann@example.com"},
		"a stranger":        {key: signer, email: "eve@example.com", reason: "not-allowed"},
		"a wrong signature": {key: other, email: "pascal@example.com", reason: "failed"},
	} {
		t.Run(name, func(t *testing.T) {
			a := start(t, p, nil)
			to, cookie, isSAML, err := a.Start(t.Context(), "corp")
			if err != nil || !isSAML {
				t.Fatal(err)
			}
			sp, err := a.SamlMetadata("corp")
			if err != nil {
				t.Fatal(err)
			}
			if b, err := xml.Marshal(sp); err != nil || !strings.Contains(string(b), "https://fw.example.com/api/v1/sign-in/corp/acs") {
				t.Errorf("metadata %s %v", b, err)
			}
			at := func(s string) url.URL { u, _ := url.Parse(s); return *u }
			idp := &saml.IdentityProvider{Key: c.key, Certificate: cert, MetadataURL: at(*p.EntityId), SSOURL: at(*p.SsoUrl), ServiceProviderProvider: spFor{sp}, SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}
			req, err := saml.NewIdpAuthnRequest(idp, httptest.NewRequest("GET", to, nil))
			if err != nil {
				t.Fatal(err)
			}
			if err := req.Validate(); err != nil {
				t.Fatal(err)
			}
			attrs := []saml.Attribute{}
			for _, g := range c.groups {
				attrs = append(attrs, saml.Attribute{Name: "groups", Values: []saml.AttributeValue{{Type: "xs:string", Value: g}}})
			}
			ses := &saml.Session{ID: "1", NameID: c.email, NameIDFormat: string(saml.EmailAddressNameIDFormat), CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), UserEmail: c.email, CustomAttributes: attrs}
			if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, ses); err != nil {
				t.Fatal(err)
			}
			form, err := req.PostBinding()
			if err != nil {
				t.Fatal(err)
			}
			post := func(cookie string) (string, string, error) {
				body := url.Values{"SAMLResponse": {form.SAMLResponse}, "RelayState": {form.RelayState}}.Encode()
				r := httptest.NewRequest("POST", "https://fw.example.com/api/v1/sign-in/corp/acs", strings.NewReader(body))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				user, token, _, err := a.FinishSAML(r, "corp", "192.0.2.1", cookie)
				return user, token, err
			}
			if _, _, err := post("other browser"); reason(err) != "expired" {
				t.Errorf("another browser finished: %v", err)
			}
			user, token, err := post(cookie)
			if reason(err) != c.reason {
				t.Fatalf("got %v, want %q", err, c.reason)
			}
			if c.reason == "" {
				if who, ok := a.Lookup(token); !ok || user != c.user || who.Name != c.user {
					t.Errorf("signed in as %+v", who)
				}
			}
			if _, _, err := post(cookie); reason(err) != "expired" {
				t.Errorf("worked twice: %v", err)
			}
		})
	}
}

func TestOutsideNeedsALocalAdministrator(t *testing.T) {
	c := engine.FirstConfig([]string{"a0", "b0"})
	c.SignIn.Url = model.Ptr("https://fw.example.com")
	c.SignIn.Providers = &[]api.Provider{{Name: "google", Type: api.ProviderTypeOidc, Issuer: model.Ptr("https://accounts.google.com"), ClientId: model.Ptr("x"), ClientSecret: model.Ptr("y")}}
	if ps := model.Validate(c); len(ps) != 1 || !strings.Contains(ps[0].Message, "Keep an administrator") {
		t.Errorf("problems %+v", ps)
	}
	c.Users[0].Password = &hash
	if ps := model.Validate(c); len(ps) != 0 {
		t.Errorf("problems %+v", ps)
	}
}

// A sign-in counts only at the place where it began. Otherwise a visitor of a
// published server could end up with a session on the web interface.
func TestPlacesAreApart(t *testing.T) {
	srv := oidcService(t, map[string]any{"email": "pascal@example.com", "email_verified": true})
	a := start(t, api.Provider{Name: "test", Type: api.ProviderTypeOidc, Issuer: &srv.URL, ClientId: model.Ptr("fw"), ClientSecret: model.Ptr("s")}, nil)
	a.outside.client = srv.Client()
	begin := func(at Place) (string, url.Values) {
		to, cookie, _, err := a.StartAt(t.Context(), at, "test", "back")
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(to)
		q := u.Query()
		if got := q.Get("redirect_uri"); got != at.Prefix+"test/callback" {
			t.Errorf("redirect %s", got)
		}
		return cookie, url.Values{"state": {q.Get("state")}, "code": {q.Get("nonce") + "|" + q.Get("code_challenge")}}
	}
	wiki := Place{Prefix: "https://wiki.example.com/.ngfw/sign-in/", Visitor: true}
	other := Place{Prefix: "https://shop.example.com/.ngfw/sign-in/", Visitor: true}
	finish := func(at Place, cookie string, q url.Values) (Login, string, error) {
		return a.Finish(httptest.NewRequest("GET", at.Prefix+"test/callback?"+q.Encode(), nil), at, "test", cookie)
	}
	cookie, q := begin(wiki)
	if _, _, _, err := a.FinishOIDC(t.Context(), "test", "192.0.2.1", cookie, q); reason(err) != "expired" {
		t.Errorf("a visitor got into the web interface: %v", err)
	}
	if _, _, err := finish(other, cookie, q); reason(err) != "expired" {
		t.Errorf("a visitor finished elsewhere: %v", err)
	}
	l, back, err := finish(wiki, cookie, q)
	if err != nil || l.User != "pascal" || l.Provider != "test" || back != "back" {
		t.Errorf("got %+v %q %v", l, back, err)
	}
	if len(a.sessions) != 0 {
		t.Error("a visitor has a session on the web interface")
	}
	cookie, q = begin(a.own())
	if _, _, err := finish(wiki, cookie, q); reason(err) != "expired" {
		t.Errorf("a sign-in of the web interface worked for a visitor: %v", err)
	}
	// Strangers who only begin don't keep administrators out.
	for range maxFlows {
		a.flows[rand.Text()] = flow{visitor: true, expires: time.Now().Add(time.Hour)}
	}
	if _, _, _, err := a.StartAt(t.Context(), wiki, "test", ""); !errors.Is(err, ErrBlocked) {
		t.Errorf("no limit: %v", err)
	}
	begin(a.own())
}
