package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func (c client) key(admin, body string) string {
	c.t.Helper()
	return c.do("POST", "/users/admin/tokens", admin, body, 200)["token"].(string)
}

func (c client) on(admin string) {
	c.change(admin, 200, func(cfg map[string]any) { cfg["api"] = map[string]any{"mcp": true} })
	c.commit(admin, 200)
}

const guestZone = `["set zone lab description \"Test\""]`

func TestKeysThatNeedApproval(t *testing.T) {
	_, net, _, admin := ready(t)
	key := net.key(admin, `{"name":"agent","approval":true}`)
	net.do("GET", "/config/running", key, "", 200)
	// Nothing that changes the firewall, whatever the role of the user is.
	net.do("POST", "/changes", key, `{"commands":`+guestZone+`}`, 403)
	net.do("POST", "/config/commit", key, `{"revision":0}`, 403)
	net.do("POST", "/users/admin/tokens", key, `{"name":"more"}`, 403)
	net.do("PUT", "/users/admin/tokens/agent", key, `{}`, 403)
	net.do("GET", "/audit", key, "", 403)
	net.change2(key, 403)

	asked := net.do("POST", "/change-requests", key, `{"title":"Add a zone","reason":"For tests","commands":`+guestZone+`}`, 200)
	if asked["state"] != "open" || len(asked["changes"].([]any)) == 0 {
		t.Fatal(asked)
	}
	// A key must not approve what it asked for, nor may another.
	net.do("POST", "/change-requests/1/apply", key, `{}`, 403)
	net.do("POST", "/change-requests/1/apply", net.key(admin, `{"name":"full"}`), `{}`, 403)
	net.do("GET", "/change-requests/1", net.key(admin, `{"name":"other","approval":true}`), "", 404)
	net.do("POST", "/change-requests/1/apply", admin, `{}`, 200)
	net.do("POST", "/change-requests/1/apply", admin, `{}`, 409)
	if got := net.do("GET", "/change-requests/1", key, "", 200); got["state"] != "applied" || got["decidedBy"] != "admin" {
		t.Error(got)
	}
	if b := jsonOf(t, net.do("GET", "/config/running", admin, "", 200)); !strings.Contains(b, `"lab"`) {
		t.Error("the zone is not there")
	}
	// The same again changes nothing, and what does not fit any more is refused.
	net.do("POST", "/change-requests", key, `{"title":"x","commands":["set zone lab2 description \"a\""]}`, 200)
	net.do("POST", "/changes", admin, `{"commands":["set zone lab2 description \"b\""],"confirmMinutes":0}`, 200)
	net.do("POST", "/change-requests/2/apply", admin, `{}`, 409)
	if got := net.do("POST", "/change-requests/2/reject", key, `{}`, 200); got["state"] != "withdrawn" {
		t.Error(got)
	}
}

func (c client) change2(token string, want int) {
	c.t.Helper()
	d := c.do("GET", "/config/draft", token, "", 200)
	c.do("PUT", "/config/draft", token, jsonOf(c.t, map[string]any{"revision": d["revision"], "config": d["config"]}), want)
}

func TestKeysLimitedToSections(t *testing.T) {
	_, net, _, admin := ready(t)
	key := net.key(admin, `{"name":"zones","sections":["zones"]}`)
	net.do("POST", "/changes", key, `{"commands":["set system hostname elsewhere"]}`, 403)
	net.do("POST", "/changes", key, `{"commands":["set user eve role admin"]}`, 403)
	net.do("POST", "/change-requests", key, `{"title":"x","commands":["set system hostname elsewhere"]}`, 403)
	// What an administrator has in the draft, or is trying out, is not for the key.
	net.do("POST", "/changes", admin, `{"commands":["set system hostname elsewhere"]}`, 200)
	net.do("POST", "/config/confirm", key, "", 403)
	net.do("DELETE", "/config/confirm", key, "", 403)
	net.do("POST", "/config/confirm", admin, "", 200)
	v := net.do("POST", "/changes", key, `{"commands":`+guestZone+`}`, 200)
	if v["confirmBy"] == nil || !strings.Contains(v["comment"].(string), "zones") {
		t.Error(v)
	}
	net.do("POST", "/config/confirm", key, "", 200)
	net.do("POST", "/system/power", key, `{"action":"restart"}`, 403)
	net.do("POST", "/users/admin/tokens", admin, `{"name":"x","sections":["users"]}`, 422)
}

func TestKeysMakeNoKeys(t *testing.T) {
	s, net, _, admin := ready(t)
	key := net.key(admin, `{"name":"full"}`)
	d := net.do("GET", "/config/draft", key, "", 200)
	cfg := d["config"].(map[string]any)
	user := cfg["users"].([]any)[0].(map[string]any)
	mine := user["tokens"].([]any)[0].(map[string]any)
	put := func(want int) {
		t.Helper()
		net.do("PUT", "/config/draft", key, jsonOf(t, map[string]any{"revision": d["revision"], "config": cfg}), want)
	}
	user["tokens"] = []any{mine, map[string]any{"name": "more", "hash": strings.Repeat("a", 64)}}
	put(403)
	mine["sources"] = []string{"10.0.0.1"}
	user["tokens"] = []any{mine}
	put(403)
	delete(mine, "sources")
	put(200)
	_ = s
}

func TestKeySourcesRateAndRotation(t *testing.T) {
	_, net, _, admin := ready(t)
	far := net.key(admin, `{"name":"far","sources":["203.0.113.0/24"]}`)
	net.do("GET", "/status", far, "", 403)
	near := net.key(admin, `{"name":"near","sources":["192.0.2.0/24"],"requestsPerMinute":600}`)
	net.do("GET", "/status", near, "", 200) // httptest comes from 192.0.2.1
	net.do("PUT", "/users/admin/tokens/near", admin, `{"requestsPerMinute":1}`, 204)
	net.do("GET", "/status", near, "", 200)
	net.do("GET", "/status", near, "", 429)
	next := net.do("POST", "/users/admin/tokens/far/rotate", admin, `{"graceHours":1}`, 200)["token"].(string)
	net.do("PUT", "/users/admin/tokens/far", admin, `{}`, 204)
	net.do("GET", "/status", far, "", 200)
	net.do("GET", "/status", next, "", 200)
	net.do("POST", "/users/admin/tokens/far/rotate", admin, `{}`, 200)
	net.do("GET", "/status", far, "", 401)
	net.do("GET", "/status", next, "", 401)
	net.do("PUT", "/users/admin/tokens/near", admin, `{"disabled":true}`, 204)
	net.do("GET", "/status", near, "", 401)
}

// cameFrom is a client behind an interface of the firewall.
func cameFrom(t *testing.T, s *Server, name string, err error) client {
	h := s.Handler(false)
	return client{t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), arrivalKey{}, arrival{name, err})))
	})}
}

func TestZonesWithOnlyTheAPI(t *testing.T) {
	s, net, _, admin := ready(t)
	net.on(admin)
	key := net.key(admin, `{"name":"k"}`)
	zone := net.do("GET", "/config/running", admin, "", 200)["zones"].([]any)
	var name, in, other string
	for _, z := range zone {
		z := z.(map[string]any)
		if i, _ := z["interfaces"].([]any); len(i) > 0 {
			if z["access"] == nil || !slices.Contains(z["access"].([]any), any("https")) {
				name, in = z["name"].(string), i[0].(string)
			} else {
				other = i[0].(string)
			}
		}
	}
	// As long as no zone is like that, it does not matter where a connection comes from.
	cameFrom(t, s, "", errors.New("unknown")).do("GET", "/session", admin, "", 200)
	net.change(admin, 200, func(cfg map[string]any) {
		for _, z := range cfg["zones"].([]any) {
			if z := z.(map[string]any); z["name"] == name {
				z["access"] = []string{"api"}
			}
		}
	})
	net.commit(admin, 200)
	s.apiOnly.at = time.Time{}
	cameFrom(t, s, other, nil).do("GET", "/session", admin, "", 200)
	for _, port := range []client{cameFrom(t, s, in, nil), cameFrom(t, s, "", errors.New("unknown")), net} {
		port.do("GET", "/status", key, "", 200)
		port.do("GET", "/status", admin, "", 401)
		port.do("GET", "/status", "", "", 401)
		port.do("POST", "/session", "", `{"username":"admin","password":"`+pw+`"}`, 401)
		for path, want := range map[string]int{"/": 401, consentPath: 403, resourceData: 200, mcpPath: 401} {
			w := httptest.NewRecorder()
			port.h.ServeHTTP(w, httptest.NewRequest("GET", "https://fw"+path, nil))
			if w.Code != want {
				t.Errorf("%s: %d, want %d", path, w.Code, want)
			}
		}
	}
}

// The kernel has to say where a connection came in, for both versions of IP and
// through a socket for both.
func TestCameInOn(t *testing.T) {
	for listen, dial := range map[string][]string{"127.0.0.1:0": {"127.0.0.1"}, "[::]:0": {"127.0.0.1", "::1"}} {
		got := make(chan arrival, 1)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got <- r.Context().Value(arrivalKey{}).(arrival)
		}))
		l, err := net.Listen("tcp", listen)
		if err != nil {
			t.Logf("not tried on %s: %v", listen, err)
			continue
		}
		srv.Listener.Close()
		srv.Listener, srv.Config.ConnContext = l, withArrival
		srv.StartTLS()
		defer srv.Close()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		for _, d := range dial {
			r, err := srv.Client().Get("https://" + net.JoinHostPort(d, port))
			if errors.Is(err, syscall.EAFNOSUPPORT) {
				t.Logf("not tried with %s: %v", d, err) // a machine without IPv6
				continue
			}
			if err != nil {
				t.Errorf("%s to %s: %v", d, listen, err)
				continue
			}
			r.Body.Close()
			if a := <-got; a.err != nil || a.name != "lo" {
				t.Errorf("%s to %s: %q, %v", d, listen, a.name, a.err)
			}
		}
	}
}

// ---- MCP ----

type withKey struct {
	key  string
	next http.RoundTripper
}

func (w withKey) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+w.key)
	return w.next.RoundTrip(r)
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	l, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range l.Tools {
		out = append(out, x.Name)
	}
	return out
}

func use(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, fails bool) string {
	t.Helper()
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(name, err)
	}
	text := r.Content[0].(*mcp.TextContent).Text
	if r.IsError != fails {
		t.Fatalf("%s: error %v, want %v: %s", name, r.IsError, fails, text)
	}
	return text
}

func TestMCP(t *testing.T) {
	s, net, _, admin := ready(t)
	srv := httptest.NewServer(s.Handler(false))
	defer srv.Close()
	agent := net.key(admin, `{"name":"agent","approval":true}`)
	post := func(token, origin string) *http.Response {
		r, _ := http.NewRequest("POST", srv.URL+mcpPath, strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if c := post(agent, "").StatusCode; c != 404 {
		t.Error("the MCP server answers although it is off:", c)
	}
	net.on(admin)
	if r := post("", ""); r.StatusCode != 401 || !strings.Contains(r.Header.Get("WWW-Authenticate"), resourceData+mcpPath) {
		t.Error(r.StatusCode, r.Header)
	}
	if c := post(admin, "").StatusCode; c != 401 {
		t.Error("a session works:", c)
	}
	if c := post(agent, "https://evil.example").StatusCode; c != 403 {
		t.Error("another website works:", c)
	}

	cs := connectTo(t, srv, agent)
	if v := cs.InitializeResult().ProtocolVersion; v != "2026-07-28" {
		t.Error("speaks", v)
	}
	names := toolNames(t, cs)
	if slices.Contains(names, "commit_change") || slices.Contains(names, "call_api") || !slices.Contains(names, "request_change") {
		t.Error(names)
	}
	if got := use(t, cs, "show_configuration", map[string]any{"path": "zone"}, false); !strings.Contains(got, "set zone") {
		t.Error(got)
	}
	if got := use(t, cs, "describe_settings", map[string]any{"path": "zone"}, false); !strings.Contains(got, "access") {
		t.Error(got)
	}
	if got := use(t, cs, "find_operations", map[string]any{"search": "interfaces status"}, false); !strings.Contains(got, `"/status/interfaces"`) {
		t.Error(got)
	}
	if got := use(t, cs, "read_api", map[string]any{"path": "/status"}, false); !strings.Contains(got, "version") {
		t.Error(got)
	}
	for _, p := range []string{"/tools/capture", "/../../oauth/token", "/status?x=1", "/nowhere", "status", "/metrics"} {
		use(t, cs, "read_api", map[string]any{"path": p}, true)
	}
	use(t, cs, "read_api", map[string]any{"path": "/audit"}, true) // only for administrators
	use(t, cs, "search_log", map[string]any{"search": "action:drop"}, false)
	got := use(t, cs, "request_change", map[string]any{"title": "Add a zone", "commands": []string{"set zone lab description \"Test\""}}, false)
	if !strings.Contains(got, `"state":"open"`) {
		t.Error(got)
	}
	use(t, cs, "request_change", map[string]any{"title": "x", "commands": []string{"set nonsense"}}, true)
	net.do("POST", "/change-requests/1/apply", admin, `{}`, 200)
	if got := use(t, cs, "get_change_request", map[string]any{"id": 1}, false); !strings.Contains(got, `"state":"applied"`) {
		t.Error(got)
	}

	full := connectTo(t, srv, net.key(admin, `{"name":"full"}`))
	if got := use(t, full, "commit_change", map[string]any{"commands": []string{"set zone lab description \"Other\""}, "comment": "hi"}, false); !strings.Contains(got, "confirmBy") {
		t.Error(got)
	}
	use(t, full, "confirm_commit", map[string]any{}, false)
	use(t, full, "call_api", map[string]any{"method": "POST", "path": "/users/admin/tokens", "body": map[string]any{"name": "more"}}, true)
	// The audit log names the key.
	if a := auditOf(t, s); !strings.Contains(a, `"token":"full"`) {
		t.Error("the audit log does not name the key")
	}
}

func connectTo(t *testing.T, srv *httptest.Server, key string) *mcp.ClientSession {
	t.Helper()
	h := &http.Client{Transport: withKey{key, http.DefaultTransport}}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: srv.URL + mcpPath, HTTPClient: h}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// ---- OAuth ----

func TestOAuth(t *testing.T) {
	s, net, _, admin := ready(t)
	form := func(path string, v url.Values) (int, map[string]any) {
		r := httptest.NewRequest("POST", "https://fw"+path, strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		net.h.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	reg := func(body string) (int, map[string]any) {
		r := httptest.NewRequest("POST", "https://fw/oauth/register", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		net.h.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	good := `{"client_name":"Agent","redirect_uris":["http://127.0.0.1/cb"]}`
	if code, _ := reg(good); code != 404 {
		t.Error("registration works while MCP is off:", code)
	}
	net.on(admin)
	for _, bad := range []string{`{"redirect_uris":["http://evil.example/cb"]}`, `{"redirect_uris":["javascript:alert(1)"]}`, `{"redirect_uris":[]}`} {
		if code, _ := reg(bad); code != 400 {
			t.Error(bad, code)
		}
	}
	code, out := reg(good)
	if code != 201 {
		t.Fatal(code, out)
	}
	id := out["client_id"].(string)
	verifier := strings.Repeat("v", 50)
	sum := sha256.Sum256([]byte(verifier))
	ask := func(change map[string]any, want int) string {
		t.Helper()
		b := map[string]any{"clientId": id, "redirectUri": "http://127.0.0.1:5000/cb", "state": "s", "resource": "https://fw/mcp",
			"codeChallenge": base64.RawURLEncoding.EncodeToString(sum[:]), "name": "my-agent", "approval": true, "days": 30}
		for k, v := range change {
			b[k] = v
		}
		to, _ := net.do("POST", "/authorizations", admin, jsonOf(t, b), want)["redirect"].(string)
		u, _ := url.Parse(to)
		if want == 200 && (u.Host != "127.0.0.1:5000" || u.Query().Get("state") != "s" || u.Query().Get("iss") != "https://fw") {
			t.Error(to)
		}
		return u.Query().Get("code")
	}
	q := "?clientId=" + url.QueryEscape(id) + "&redirectUri="
	if got := net.do("GET", "/authorizations"+q+url.QueryEscape("http://127.0.0.1:5000/cb"), admin, "", 200); got["name"] != "Agent" || got["verified"] != false || got["local"] != true {
		t.Error(got)
	}
	net.do("GET", "/authorizations"+q+url.QueryEscape("http://127.0.0.1:5000/other"), admin, "", 422)
	net.do("GET", "/authorizations"+q+url.QueryEscape("https://evil.example/cb"), admin, "", 422)
	net.do("GET", "/authorizations?clientId="+url.QueryEscape("https://127.0.0.1/c.json")+"&redirectUri=https://x.example/", admin, "", 422)
	ask(map[string]any{"resource": "https://other/mcp"}, 422) // the link of another server
	ask(map[string]any{"codeChallenge": ""}, 422)
	ask(map[string]any{"redirectUri": "https://evil.example/cb"}, 422)
	net.do("POST", "/authorizations", net.key(admin, `{"name":"full"}`), `{"clientId":"x","redirectUri":"x","codeChallenge":"x","name":"x"}`, 403)

	trade := func(code, verifier string) (int, map[string]any) {
		return form("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {id}, "redirect_uri": {"http://127.0.0.1:5000/cb"}, "code_verifier": {verifier}, "resource": {"https://fw/mcp"}})
	}
	c := ask(nil, 200)
	if code, _ := trade(c, "wrong"); code != 400 {
		t.Error("a wrong verifier works")
	}
	if code, _ := trade(c, verifier); code != 400 {
		t.Error("a code works after a failed try")
	}
	c = ask(nil, 200)
	code, got := trade(c, verifier)
	if code != 200 {
		t.Fatal(code, got)
	}
	if code, _ := trade(c, verifier); code != 400 {
		t.Error("a code works twice")
	}
	access, refresh := got["access_token"].(string), got["refresh_token"].(string)
	// Only for the MCP server.
	net.do("GET", "/status", access, "", 403)
	srv := httptest.NewServer(s.Handler(false))
	defer srv.Close()
	use(t, connectTo(t, srv, access), "read_api", map[string]any{"path": "/status"}, false)

	again := func(r string) (int, map[string]any) {
		return form("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r}, "client_id": {id}})
	}
	code, next := again(refresh)
	if code != 200 {
		t.Fatal(code, next)
	}
	// The old one again means that somebody has a copy, so all of them end.
	if code, _ := again(refresh); code != 400 {
		t.Error("an old refresh token works")
	}
	if code, _ := again(next["refresh_token"].(string)); code != 400 {
		t.Error("the refresh token works after a copy was used")
	}
	if c, _ := s.auth.Use(next["access_token"].(string), "192.0.2.1"); c.Name != "" {
		t.Error("the access token works after a copy was used")
	}
	_, got = trade(ask(nil, 200), verifier)
	net.do("DELETE", "/users/admin/tokens/my-agent", admin, "", 204)
	if c, _ := s.auth.Use(got["access_token"].(string), "192.0.2.1"); c.Name != "" {
		t.Error("the access token works after the key is gone")
	}
}

func TestClientMetadata(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := "https://" + r.Host + r.URL.Path
		switch r.URL.Path {
		case "/other.json":
			id = "https://else.example/c.json"
		case "/away.json":
			http.Redirect(w, r, "/good.json", http.StatusFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": id, "client_name": "A\u202eB", "redirect_uris": []string{"https://app.example/cb"}})
	}))
	defer srv.Close()
	h := srv.Client()
	h.CheckRedirect = documents.CheckRedirect
	c, host, err := lookUp(context.Background(), h, srv.URL+"/good.json")
	if err != nil || host == "" || c.Name != "AB" || !c.allows("https://app.example/cb") || c.allows("https://app.example/cb2") || c.allows("http://app.example/cb") {
		t.Error(c, host, err)
	}
	for _, p := range []string{"/other.json", "/away.json", "/", "/x/../good.json", "/good.json#x"} {
		if _, _, err := lookUp(context.Background(), h, srv.URL+p); err == nil {
			t.Error(p, "is accepted")
		}
	}
	// The real client reaches no private address.
	if _, _, err := lookUp(context.Background(), documents, srv.URL+"/good.json"); err == nil {
		t.Error("a private address is reached")
	}
}

func TestSectionsHoldNoAccess(t *testing.T) {
	for _, x := range model.Sections() {
		if slices.Contains([]string{"users", "groups", "signIn", "api", "assistant", "central"}, x.Name) {
			t.Error(x.Name, "can be given to a key")
		}
	}
	if newKeys(api.Config{}, api.Config{Users: []api.User{{Name: "a"}}}) {
		t.Error("a user without keys counts as a new key")
	}
}

func auditOf(t *testing.T, s *Server) string {
	t.Helper()
	b, err := os.ReadFile(s.auditPath())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
