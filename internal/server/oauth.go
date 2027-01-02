package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"code.dny.dev/ssrf"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/assistant"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// The firewall is its own authorization server for its MCP server, as the Model Context
// Protocol asks for: OAuth 2.1 with PKCE, metadata for discovery, and clients that
// say who they are with a document on their website, or that register themselves.

const (
	resourceData = "/.well-known/oauth-protected-resource"
	issuerData   = "/.well-known/oauth-authorization-server"
	consentPath  = "/oauth/authorize" // a page of the web interface
	maxForm      = 16 << 10
	dynamic      = "dyn."
	mcpScope     = "mcp"
)

func oauthPath(p string) bool {
	return strings.HasPrefix(p, "/oauth/") && p != consentPath || strings.HasPrefix(p, "/.well-known/oauth-")
}

// hostname is a host without its port.
func hostname(h string) string {
	u := url.URL{Host: h}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// signInHost is where the web interface is for somebody who reached host.
func signInHost(host string, web bool) string {
	if web {
		return host
	}
	h := hostname(host)
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return h
}

func plainJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// oauthError is an answer as RFC 6749 has it.
func oauthError(w http.ResponseWriter, code int, kind, text string) {
	plainJSON(w, code, map[string]string{"error": kind, "error_description": text})
}

// oauth serves what clients need besides the consent page. web says whether the web
// interface is on the same port.
func (s *Server) oauth(mux *http.ServeMux, web bool) {
	on := func(f http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !model.Mcp(s.engine.View()) || !hostRE.MatchString(r.Host) {
				writeError(w, fail(http.StatusNotFound, "The MCP server is off"))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxForm)
			f(w, r)
		}
	}
	resource := on(func(w http.ResponseWriter, r *http.Request) {
		plainJSON(w, http.StatusOK, map[string]any{
			"resource": "https://" + r.Host + mcpPath, "authorization_servers": []string{"https://" + r.Host},
			"scopes_supported": []string{mcpScope}, "bearer_methods_supported": []string{"header"}, "resource_name": "Kuvryn Guard",
		})
	})
	mux.HandleFunc("GET "+resourceData, resource)
	mux.HandleFunc("GET "+resourceData+mcpPath, resource)
	mux.HandleFunc("GET "+issuerData, on(func(w http.ResponseWriter, r *http.Request) {
		at := "https://" + r.Host
		plainJSON(w, http.StatusOK, map[string]any{
			"issuer": at, "authorization_endpoint": "https://" + signInHost(r.Host, web) + consentPath, "token_endpoint": at + "/oauth/token",
			"registration_endpoint": at + "/oauth/register", "revocation_endpoint": at + "/oauth/revoke",
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
			"revocation_endpoint_auth_methods_supported": []string{"none"}, "scopes_supported": []string{mcpScope},
			"client_id_metadata_document_supported": true, "authorization_response_iss_parameter_supported": true,
		})
	}))
	mux.HandleFunc("POST /oauth/register", on(register))
	mux.HandleFunc("POST /oauth/token", on(s.giveTokens))
	mux.HandleFunc("POST /oauth/revoke", on(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil {
			oauthError(w, http.StatusBadRequest, "invalid_request", "Send a form")
			return
		}
		s.auth.Revoke(r.PostForm.Get("token"))
		w.WriteHeader(http.StatusOK)
	}))
	none := func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, fail(http.StatusNotFound, "There is no such address"))
	}
	for _, p := range []string{"/.well-known/oauth-protected-resource/", "/.well-known/oauth-authorization-server/", "/oauth/token", "/oauth/register", "/oauth/revoke"} {
		mux.HandleFunc(p, none)
	}
}

func (s *Server) giveTokens(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "Send a form")
		return
	}
	f := r.PostForm
	resource := ""
	if v := f.Get("resource"); v != "" {
		u, err := mcpAddress(v)
		if err != nil {
			oauthError(w, http.StatusBadRequest, "invalid_target", "This is not the address of the MCP server")
			return
		}
		resource = u
	}
	var g auth.Grant
	var err error
	action := "Sign in with OAuth"
	switch f.Get("grant_type") {
	case "authorization_code":
		g, err = s.auth.Redeem(f.Get("code"), clientKey(f.Get("client_id")), f.Get("redirect_uri"), f.Get("code_verifier"), resource)
	case "refresh_token":
		action = ""
		g, err = s.auth.Refresh(f.Get("refresh_token"), clientKey(f.Get("client_id")))
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "Use authorization_code or refresh_token")
		return
	}
	if err != nil {
		if !errors.Is(err, auth.ErrGrant) {
			slog.Warn("a client cannot get its access", "error", err)
		}
		oauthError(w, http.StatusBadRequest, "invalid_grant", sentence(err.Error()))
		return
	}
	if action != "" {
		addr, _, _ := net.SplitHostPort(r.RemoteAddr)
		s.record(&caller{Caller: auth.Caller{Name: g.User, Token: g.Key}, addr: addr, detail: g.Key}, action, nil)
	}
	plainJSON(w, http.StatusOK, map[string]any{
		"access_token": g.Access, "token_type": "Bearer", "expires_in": int(g.Expires.Seconds()), "refresh_token": g.Refresh, "scope": mcpScope,
	})
}

// ---- clients ----

// oauthClient is who asks for access.
type oauthClient struct {
	Name      string   `json:"client_name"`
	Redirects []string `json:"redirect_uris"`
}

func loopback(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// goodRedirect accepts https, and http to a program on the same device.
func goodRedirect(s string) bool {
	u, err := url.Parse(s)
	return err == nil && len(s) <= 2000 && u.Host != "" && u.User == nil && u.Fragment == "" && !strings.Contains(s, "#") &&
		(u.Scheme == "https" || u.Scheme == "http" && loopback(hostname(u.Host)))
}

// allows reports whether the client may get the code at s. Programs on a device take any
// port that is free, see RFC 8252.
func (c oauthClient) allows(s string) bool {
	if !goodRedirect(s) {
		return false
	}
	if slices.Contains(c.Redirects, s) {
		return true
	}
	u, _ := url.Parse(s)
	if u.Scheme != "http" {
		return false
	}
	return slices.ContainsFunc(c.Redirects, func(r string) bool {
		x, err := url.Parse(r)
		return err == nil && x.Scheme == "http" && hostname(x.Host) == hostname(u.Host) && x.EscapedPath() == u.EscapedPath() && x.RawQuery == u.RawQuery
	})
}

func (c *oauthClient) check() error {
	c.Name = strings.Join(strings.Fields(assistant.Plain(c.Name)), " ")
	if r := []rune(c.Name); len(r) > 60 {
		c.Name = string(r[:60])
	}
	if len(c.Redirects) == 0 || len(c.Redirects) > 10 || slices.ContainsFunc(c.Redirects, func(s string) bool { return !goodRedirect(s) }) {
		return errors.New("redirect_uris must be https, or http on localhost, and at most ten")
	}
	return nil
}

// register answers a client that has no website. Nothing is kept: the ID holds what the
// client said, so strangers cannot fill anything.
func register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		oauthClient
		Method string `json:"token_endpoint_auth_method"`
	}
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" || json.NewDecoder(r.Body).Decode(&in) != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "Send JSON")
		return
	}
	if err := in.check(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", sentence(err.Error()))
		return
	}
	b, _ := json.Marshal(in.oauthClient)
	id := dynamic + base64.RawURLEncoding.EncodeToString(b)
	if len(id) > 4000 {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "This is too long")
		return
	}
	plainJSON(w, http.StatusCreated, map[string]any{
		"client_id": id, "client_id_issued_at": time.Now().Unix(), "client_name": in.Name, "redirect_uris": in.Redirects,
		"token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "scope": mcpScope,
	})
}

// clientKey is how the configuration knows a client. IDs of clients that registered
// themselves are long and say nothing.
func clientKey(id string) string {
	if strings.HasPrefix(id, dynamic) {
		d := sha256.Sum256([]byte(id))
		return dynamic + hex.EncodeToString(d[:16])
	}
	return id
}

// documents fetches what clients say on their website. The address comes from a link that
// anyone can send to a user, so it never reaches a private network and follows nothing.
var documents = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 4 * time.Second, Control: ssrf.New(ssrf.WithPorts(443)).Safe}).DialContext,
		TLSHandshakeTimeout: 4 * time.Second, DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func lookUp(ctx context.Context, h *http.Client, id string) (oauthClient, string, error) {
	var c oauthClient
	bad := func(format string, args ...any) (oauthClient, string, error) {
		return oauthClient{}, "", fail(http.StatusUnprocessableEntity, format, args...)
	}
	if rest, ok := strings.CutPrefix(id, dynamic); ok {
		b, err := base64.RawURLEncoding.DecodeString(rest)
		if err != nil || json.Unmarshal(b, &c) != nil || c.check() != nil {
			return bad("The client ID is not valid")
		}
		return c, "", nil
	}
	u, err := url.Parse(id)
	if err != nil || len(id) > 2000 || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Contains(id, "#") || len(u.Path) < 2 || u.Path != cleanPath(u.Path) {
		return bad("The client ID is not valid")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return bad("The client ID is not valid")
	}
	r.Header.Set("Accept", "application/json")
	resp, err := h.Do(r)
	if err != nil {
		slog.Info("the metadata of an OAuth client cannot be read", "client", id, "error", err)
		return bad("%s does not answer, so it is not clear who asks", u.Host)
	}
	defer resp.Body.Close()
	var doc struct {
		oauthClient
		ID     string  `json:"client_id"`
		Method *string `json:"token_endpoint_auth_method"`
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK || json.Unmarshal(b, &doc) != nil {
		return bad("%s has no metadata of this client", u.Host)
	}
	if doc.ID != id || doc.Method != nil && *doc.Method != "none" || doc.check() != nil {
		return bad("The metadata of this client at %s are not valid", u.Host)
	}
	return doc.oauthClient, u.Host, nil
}

func cleanPath(p string) string {
	for _, x := range strings.Split(p, "/") {
		if x == "." || x == ".." {
			return ""
		}
	}
	return p
}

func (s *Server) client(ctx context.Context, id, redirect string) (api.OauthClient, error) {
	if !model.Mcp(s.engine.View()) {
		return api.OauthClient{}, fail(http.StatusNotFound, "The MCP server is off")
	}
	c, host, err := lookUp(ctx, documents, id)
	if err != nil {
		return api.OauthClient{}, err
	}
	if !c.allows(redirect) {
		return api.OauthClient{}, fail(http.StatusUnprocessableEntity, "The client did not register the address it wants the answer at, so this link may be forged")
	}
	u, _ := url.Parse(redirect)
	out := api.OauthClient{Name: c.Name, RedirectHost: u.Host, Local: loopback(hostname(u.Host)), Verified: host != ""}
	if out.Name == "" {
		out.Name = "Unnamed client"
	}
	if host != "" {
		out.Host = &host
	}
	return out, nil
}

func (s *Server) GetAuthorization(ctx context.Context, r api.GetAuthorizationRequestObject) (api.GetAuthorizationResponseObject, error) {
	c, err := s.client(ctx, r.Params.ClientId, r.Params.RedirectUri)
	return api.GetAuthorization200JSONResponse(c), err
}

// mcpAddress is the address of an MCP server in one spelling.
func mcpAddress(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !hostRE.MatchString(u.Host) ||
		strings.TrimSuffix(u.Path, "/") != mcpPath {
		return "", errors.New("not an MCP server of this firewall")
	}
	return "https://" + strings.ToLower(strings.TrimSuffix(u.Host, ":443")) + mcpPath, nil
}

var challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func (s *Server) AuthorizeClient(ctx context.Context, r api.AuthorizeClientRequestObject) (api.AuthorizeClientResponseObject, error) {
	c, b := from(ctx), r.Body
	c.detail = c.Name + " " + b.Name
	who, err := s.client(ctx, b.ClientId, b.RedirectUri)
	if err != nil {
		return nil, err
	}
	if !challengeRE.MatchString(b.CodeChallenge) {
		return nil, fail(http.StatusUnprocessableEntity, "The client has to use PKCE with S256")
	}
	asked := model.Str(b.Resource)
	if asked == "" {
		asked = "https://" + c.request.Host + mcpPath
	}
	// A page that claims to be an MCP server could send people here to get the access of
	// another one, so it must be the host that the browser is at now.
	resource, err := mcpAddress(asked)
	if err != nil || hostname(strings.TrimSuffix(strings.TrimPrefix(resource, "https://"), mcpPath)) != hostname(c.request.Host) {
		return nil, fail(http.StatusUnprocessableEntity, "The client wants access to %s, which is not this address of the firewall. Open the firewall at the same host name that the client uses", asked)
	}
	stop, _, err := until(model.Int(b.Days))
	if err != nil {
		return nil, err
	}
	about := words(b.Description)
	if about == nil {
		about = &who.Name
	}
	t := api.Token{
		Name: b.Name, Description: about, Role: b.Role, Approval: ifTrue(b.Approval), Sections: some(b.Sections), Sources: some(b.Sources),
		RequestsPerMinute: b.RequestsPerMinute, Expires: stop, Client: model.Ptr(clientKey(b.ClientId)),
	}
	if err := s.keyLimits(t); err != nil {
		return nil, err
	}
	code, err := s.auth.Authorize(c.Name, t, b.RedirectUri, b.CodeChallenge, resource)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(b.RedirectUri)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("code", code)
	if b.State != nil {
		q.Set("state", *b.State)
	}
	q.Set("iss", strings.TrimSuffix(resource, mcpPath))
	u.RawQuery = q.Encode()
	c.detail = fmt.Sprintf("%s %s for %s", c.Name, b.Name, who.Name)
	return api.AuthorizeClient200JSONResponse{Redirect: u.String()}, nil
}
