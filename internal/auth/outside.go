package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"golang.org/x/oauth2"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
)

const (
	flowTime = 10 * time.Minute
	maxFlows = 1000
	apiPath  = "/api/v1/sign-in/"
)

// ErrNoProvider is returned for an outside service that is not set up.
var ErrNoProvider = errors.New("there is no such sign-in service")

// Refused says why an outside sign-in did not work. Code is for the web
// interface, which has a text for each.
type Refused struct {
	Code string
	Err  error
}

func (r *Refused) Error() string { return r.Err.Error() }

func refuse(code, format string, args ...any) error {
	return &Refused{code, fmt.Errorf(format, args...)}
}

// flow is a sign-in that went to an outside service and is not back yet.
type flow struct {
	provider string
	browser  string // digest of the cookie, so that only the same browser can finish
	verifier string // PKCE
	nonce    string
	request  string // SAML request ID
	expires  time.Time
	place    string // where the service sends the browser back to
	back     string // what Start was told to remember
	visitor  bool
}

// Place is where people sign in through outside services: on the web interface
// of the firewall, or before a published service.
type Place struct {
	// Prefix is the address below which services send browsers back, with a
	// slash at the end.
	Prefix string
	// Visitor says that this is not the web interface. Anybody on the internet
	// can begin such a sign-in, so these don't count for the limit of the others.
	Visitor bool
}

// own is the place on the web interface.
func (a *Auth) own() Place {
	base := strings.TrimRight(model.Str(a.engine.View().SignIn.Url), "/")
	if base == "" {
		return Place{}
	}
	return Place{Prefix: base + apiPath}
}

// outside caches what services publish about themselves.
type outside struct {
	mu     sync.Mutex
	client *http.Client // for tests
	oidc   map[string]*oidc.Provider
	saml   map[string]cachedMetadata
}

type cachedMetadata struct {
	entity *saml.EntityDescriptor
	until  time.Time
}

func (o *outside) http() *http.Client {
	if o.client != nil {
		return o.client
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// Options lists the services to offer on the sign-in page.
func (a *Auth) Options() []api.SignInOption {
	out := []api.SignInOption{}
	for _, p := range model.Providers(a.engine.View()) {
		if model.Bool(p.Disabled) || model.Directory(p) {
			continue
		}
		label := model.Str(p.Label)
		if label == "" {
			label = p.Name
		}
		out = append(out, api.SignInOption{Name: p.Name, Label: label})
	}
	return out
}

func (a *Auth) provider(name string) (p api.Provider, err error) {
	c := a.engine.View()
	for _, p := range model.Providers(c) {
		if p.Name == name && !model.Bool(p.Disabled) && !model.Directory(p) {
			return p, nil
		}
	}
	return p, ErrNoProvider
}

func (a *Auth) discover(ctx context.Context, issuer string) (*oidc.Provider, error) {
	a.outside.mu.Lock()
	defer a.outside.mu.Unlock()
	if p := a.outside.oidc[issuer]; p != nil {
		return p, nil
	}
	// The provider keeps this context to fetch new keys later.
	keep := oidc.ClientContext(context.WithoutCancel(ctx), a.outside.http())
	p, err := oidc.NewProvider(keep, issuer)
	if err != nil {
		return nil, err
	}
	if a.outside.oidc == nil {
		a.outside.oidc = map[string]*oidc.Provider{}
	}
	a.outside.oidc[issuer] = p
	return p, nil
}

func oauth(p api.Provider, place string, d *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: model.Str(p.ClientId), ClientSecret: model.Str(p.ClientSecret),
		Endpoint: d.Endpoint(), RedirectURL: place + p.Name + "/callback",
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
	}
}

func (a *Auth) metadata(ctx context.Context, p api.Provider) (*saml.EntityDescriptor, error) {
	address := model.Str(p.MetadataUrl)
	if address == "" {
		cert, err := model.Certificate(model.Str(p.Certificate))
		if err != nil {
			return nil, err
		}
		key := saml.KeyDescriptor{Use: "signing"}
		key.KeyInfo.X509Data.X509Certificates = []saml.X509Certificate{{Data: cert}}
		return &saml.EntityDescriptor{
			EntityID: model.Str(p.EntityId),
			IDPSSODescriptors: []saml.IDPSSODescriptor{{
				SSODescriptor:        saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: []saml.KeyDescriptor{key}}},
				SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: model.Str(p.SsoUrl)}},
			}},
		}, nil
	}
	a.outside.mu.Lock()
	defer a.outside.mu.Unlock()
	if m, ok := a.outside.saml[address]; ok && time.Now().Before(m.until) {
		return m.entity, nil
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, err
	}
	m, err := samlsp.FetchMetadata(ctx, a.outside.http(), *u)
	if err != nil {
		return nil, err
	}
	if a.outside.saml == nil {
		a.outside.saml = map[string]cachedMetadata{}
	}
	a.outside.saml[address] = cachedMetadata{m, time.Now().Add(6 * time.Hour)}
	return m, nil
}

func service(p api.Provider, place string, idp *saml.EntityDescriptor) (*saml.ServiceProvider, error) {
	at := func(what string) url.URL {
		u, _ := url.Parse(place + p.Name + "/" + what)
		return *u
	}
	if place == "" {
		return nil, errors.New("the address of the web interface is not set")
	}
	return &saml.ServiceProvider{
		MetadataURL: at("metadata"), AcsURL: at("acs"), IDPMetadata: idp,
		AuthnNameIDFormat:                saml.EmailAddressNameIDFormat,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		RejectSHA1Signatures:             true,
	}, nil
}

// SamlMetadata describes this firewall for a SAML service.
func (a *Auth) SamlMetadata(name string) (*saml.EntityDescriptor, error) {
	return a.SamlMetadataAt(a.own(), name)
}

// SamlMetadataAt does the same for another place.
func (a *Auth) SamlMetadataAt(at Place, name string) (*saml.EntityDescriptor, error) {
	p, err := a.provider(name)
	if err != nil {
		return nil, err
	}
	if p.Type != api.ProviderTypeSaml {
		return nil, ErrNoProvider
	}
	sp, err := service(p, at.Prefix, &saml.EntityDescriptor{})
	if err != nil {
		return nil, err
	}
	return sp.Metadata(), nil
}

// Start begins a sign-in at an outside service. The browser goes to target and
// keeps cookie until it is back.
func (a *Auth) Start(ctx context.Context, name string) (target, cookie string, isSAML bool, err error) {
	return a.StartAt(ctx, a.own(), name, "")
}

// StartAt does the same at another place. FinishAt returns back.
func (a *Auth) StartAt(ctx context.Context, at Place, name, back string) (target, cookie string, isSAML bool, err error) {
	p, err := a.provider(name)
	if err != nil {
		return "", "", false, err
	}
	cookie = rand.Text() + rand.Text()
	state := rand.Text()
	f := flow{provider: name, browser: passwd.Digest(cookie), expires: time.Now().Add(flowTime), place: at.Prefix, back: back, visitor: at.Visitor}
	if p.Type == api.ProviderTypeSaml {
		idp, err := a.metadata(ctx, p)
		if err != nil {
			return "", "", true, refuse("unreachable", "reading the metadata: %w", err)
		}
		sp, err := service(p, at.Prefix, idp)
		if err != nil {
			return "", "", true, err
		}
		where := sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)
		if where == "" {
			return "", "", true, refuse("unreachable", "the service has no sign-in address for redirects")
		}
		r, err := sp.MakeAuthenticationRequest(where, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
		if err != nil {
			return "", "", true, err
		}
		u, err := r.Redirect(state, sp)
		if err != nil {
			return "", "", true, err
		}
		f.request, target = r.ID, u.String()
	} else {
		d, err := a.discover(ctx, model.Str(p.Issuer))
		if err != nil {
			return "", "", false, refuse("unreachable", "asking the service for its settings: %w", err)
		}
		f.verifier, f.nonce = oauth2.GenerateVerifier(), rand.Text()
		opts := []oauth2.AuthCodeOption{oidc.Nonce(f.nonce), oauth2.S256ChallengeOption(f.verifier)}
		if ds := model.List(p.Domains); model.Google(p) && len(ds) == 1 {
			opts = append(opts, oauth2.SetAuthURLParam("hd", ds[0])) // offers the right account first
		}
		target = oauth(p, at.Prefix, d).AuthCodeURL(state, opts...)
	}
	a.Sweep()
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, o := range a.flows {
		if o.visitor == at.Visitor {
			n++
		}
	}
	if n >= maxFlows {
		return "", "", false, ErrBlocked
	}
	a.flows[state] = f
	return target, cookie, p.Type == api.ProviderTypeSaml, nil
}

// take returns the flow that a browser comes back from. Each works once.
func (a *Auth) take(at Place, provider, state, cookie string) (flow, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f, ok := a.flows[state]
	if !ok || f.provider != provider || f.place != at.Prefix || f.visitor != at.Visitor || f.browser != passwd.Digest(cookie) || time.Now().After(f.expires) {
		return flow{}, refuse("expired", "the sign-in was not started in this browser, or took too long")
	}
	delete(a.flows, state)
	return f, nil
}

// person is what an outside service says about a user.
type person struct {
	email  string
	groups []string
}

// Finish checks what the browser brings back from an outside service. It
// returns who signed in, without starting a session, and what StartAt was told
// to remember. The name in the login says who tried, also with an error.
func (a *Auth) Finish(r *http.Request, at Place, name, cookie string) (l Login, back string, err error) {
	p, err := a.provider(name)
	if err != nil {
		return l, "", err
	}
	var who person
	if p.Type == api.ProviderTypeSaml {
		who, back, err = a.finishSAML(r, at, p, cookie)
	} else {
		who, back, err = a.finishOIDC(r.Context(), at, p, cookie, r.URL.Query())
	}
	if err != nil {
		return l, back, err
	}
	l, err = a.accept(p, who)
	return l, back, err
}

// FinishOIDC does the same for the web interface with an OpenID Connect
// service, and starts a session.
func (a *Auth) FinishOIDC(ctx context.Context, name, addr, cookie string, q url.Values) (user, token string, expires time.Time, err error) {
	p, err := a.provider(name)
	if err != nil {
		return "", "", expires, err
	}
	who, _, err := a.finishOIDC(ctx, a.own(), p, cookie, q)
	if err != nil {
		return "", "", expires, err
	}
	return a.welcome(p, addr, who)
}

// welcome starts a session for a person, if they may sign in.
func (a *Auth) welcome(p api.Provider, addr string, who person) (user, token string, expires time.Time, err error) {
	l, err := a.accept(p, who)
	if err == nil {
		token, expires = a.Open(addr, l)
	}
	return l.User, token, expires, err
}

func (a *Auth) finishOIDC(ctx context.Context, at Place, p api.Provider, cookie string, q url.Values) (who person, back string, err error) {
	f, err := a.take(at, p.Name, q.Get("state"), cookie)
	if err != nil {
		return who, "", err
	}
	if e := q.Get("error"); e != "" {
		return who, f.back, refuse("failed", "the service answered %q", e)
	}
	who, err = a.redeem(ctx, p, at.Prefix, f, q.Get("code"))
	return who, f.back, err
}

func (a *Auth) redeem(ctx context.Context, p api.Provider, place string, f flow, code string) (person, error) {
	d, err := a.discover(ctx, model.Str(p.Issuer))
	if err != nil {
		return person{}, refuse("unreachable", "asking the service for its settings: %w", err)
	}
	ctx = oidc.ClientContext(ctx, a.outside.http())
	t, err := oauth(p, place, d).Exchange(ctx, code, oauth2.VerifierOption(f.verifier))
	if err != nil {
		return person{}, refuse("failed", "exchanging the code: %w", err)
	}
	raw, _ := t.Extra("id_token").(string)
	id, err := d.Verifier(&oidc.Config{ClientID: model.Str(p.ClientId)}).Verify(ctx, raw)
	if err != nil {
		return person{}, refuse("failed", "checking the ID token: %w", err)
	}
	if id.Nonce != f.nonce {
		return person{}, refuse("failed", "the ID token belongs to another sign-in")
	}
	claims := map[string]any{}
	if err := id.Claims(&claims); err != nil {
		return person{}, refuse("failed", "reading the ID token: %w", err)
	}
	return readClaims(p, claims)
}

func readClaims(p api.Provider, claims map[string]any) (person, error) {
	who := person{email: strings.ToLower(text(claims["email"]))}
	verified := fmt.Sprint(claims["email_verified"]) == "true" // some services send a string
	if tenant, ok := model.Microsoft(p); ok {
		// Microsoft does not say whether an address is verified. In a single
		// directory only its administrators set addresses. Those of other
		// directories may write there what they like.
		if tenant == "" || !strings.EqualFold(text(claims["tid"]), tenant) {
			return who, refuse("not-allowed", "the account is not of the directory of this firewall")
		}
		if v, ok := claims["xms_edov"]; ok && fmt.Sprint(v) != "true" && fmt.Sprint(v) != "1" {
			return who, refuse("no-email", "the domain of %s is not verified in the directory", who.email)
		}
		if who.email == "" { // people without a mailbox
			who.email = strings.ToLower(text(claims["preferred_username"]))
		}
		if m, _ := claims["_claim_names"].(map[string]any); m["groups"] != nil {
			slog.Warn("Microsoft left out the groups, because there are too many. Choose \"Groups assigned to the application\" there", "user", who.email)
		}
		verified = true
	}
	if who.email == "" {
		return who, refuse("no-email", "the service gave no mail address")
	}
	if !verified && !model.Bool(p.TrustEmail) {
		return who, refuse("no-email", "the service does not say that %s is verified", who.email)
	}
	if model.Google(p) && !strings.HasSuffix(who.email, "@gmail.com") {
		// For other addresses Google only vouches for its Workspace domains.
		hd := strings.ToLower(text(claims["hd"]))
		if hd == "" {
			return who, refuse("not-allowed", "%s is not an account of a Google Workspace", who.email)
		}
	}
	name := model.Str(p.GroupsClaim)
	if name == "" {
		name = "groups"
	}
	switch g := claims[name].(type) {
	case string:
		who.groups = []string{g}
	case []any:
		for _, x := range g {
			who.groups = append(who.groups, text(x))
		}
	}
	return who, nil
}

func text(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	}
	return ""
}

// FinishSAML does the same as FinishOIDC for the answer of a SAML service.
func (a *Auth) FinishSAML(r *http.Request, name, addr, cookie string) (user, token string, expires time.Time, err error) {
	p, err := a.provider(name)
	if err != nil {
		return "", "", expires, err
	}
	if p.Type != api.ProviderTypeSaml {
		return "", "", expires, ErrNoProvider
	}
	who, _, err := a.finishSAML(r, a.own(), p, cookie)
	if err != nil {
		return "", "", expires, err
	}
	return a.welcome(p, addr, who)
}

func (a *Auth) finishSAML(r *http.Request, at Place, p api.Provider, cookie string) (who person, back string, err error) {
	if err := r.ParseForm(); err != nil {
		return who, "", refuse("failed", "reading the answer: %w", err)
	}
	f, err := a.take(at, p.Name, r.PostForm.Get("RelayState"), cookie)
	if err != nil {
		return who, "", err
	}
	idp, err := a.metadata(r.Context(), p)
	if err != nil {
		return who, f.back, refuse("unreachable", "reading the metadata: %w", err)
	}
	sp, err := service(p, at.Prefix, idp)
	if err != nil {
		return who, f.back, err
	}
	as, err := sp.ParseResponse(r, []string{f.request})
	if err != nil {
		var ir *saml.InvalidResponseError
		if errors.As(err, &ir) {
			err = ir.PrivateErr
		}
		return who, f.back, refuse("failed", "checking the answer: %w", err)
	}
	return readAssertion(p, as), f.back, nil
}

func readAssertion(p api.Provider, as *saml.Assertion) person {
	var who person
	if as.Subject != nil && as.Subject.NameID != nil {
		who.email = as.Subject.NameID.Value
	}
	claim := model.Str(p.GroupsClaim)
	if claim == "" {
		claim = "groups"
	}
	for _, st := range as.AttributeStatements {
		for _, at := range st.Attributes {
			for _, v := range at.Values {
				switch {
				case at.Name == claim || at.FriendlyName == claim:
					who.groups = append(who.groups, v.Value)
				case (at.Name == "email" || at.FriendlyName == "email" || at.Name == "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress") && strings.Contains(v.Value, "@"):
					who.email = v.Value
				}
			}
		}
	}
	who.email = strings.ToLower(who.email)
	return who
}

// accept decides whether a person may sign in, and as whom.
func (a *Auth) accept(p api.Provider, who person) (Login, error) {
	s := Login{User: who.email, Provider: p.Name}
	c := a.engine.View()
	_, domain, ok := strings.Cut(who.email, "@")
	if !ok {
		return Login{}, refuse("no-email", "the service gave no mail address")
	}
	if ds := model.List(p.Domains); len(ds) > 0 && !slices.ContainsFunc(ds, func(d string) bool { return strings.EqualFold(d, domain) }) {
		return s, refuse("not-allowed", "%s is not of an accepted domain", who.email)
	}
	if g := model.Str(p.DefaultGroup); g != "" {
		s.Groups = append(s.Groups, g)
	}
	for _, g := range c.Groups {
		if slices.ContainsFunc(model.List(g.External), func(x string) bool { return slices.Contains(who.groups, x) }) && !slices.Contains(s.Groups, g.Name) {
			s.Groups = append(s.Groups, g.Name)
		}
	}
	i := slices.IndexFunc(c.Users, func(u api.User) bool { return strings.EqualFold(model.Str(u.Email), who.email) })
	if i >= 0 {
		s.User = c.Users[i].Name
		if model.Off(c.Users[i]) {
			return s, refuse("not-allowed", "%s is turned off or its time is over", s.User)
		}
	} else if len(s.Groups) == 0 {
		return s, refuse("not-allowed", "%s is not a user of this firewall", who.email)
	} else if _, taken := model.User(c, who.email); taken {
		// A user with this name but another address is somebody else.
		return s, refuse("not-allowed", "a user named %s has another mail address", who.email)
	}
	return s, nil
}
