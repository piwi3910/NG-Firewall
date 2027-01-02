package server

import (
	"fmt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/audit"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/passwd"
)

const pw = "long enough pw"

func (c client) signIn(user, password, extra string, want int) string {
	c.t.Helper()
	t, _ := c.do("POST", "/session", "", fmt.Sprintf(`{"username":%q,"password":%q%s}`, user, password, extra), want)["token"].(string)
	return t
}

// change edits the draft through the API.
func (c client) change(token string, want int, f func(cfg map[string]any)) {
	c.t.Helper()
	d := c.do("GET", "/config/draft", token, "", 200)
	f(d["config"].(map[string]any))
	c.do("PUT", "/config/draft", token, jsonOf(c.t, map[string]any{"revision": d["revision"], "config": d["config"]}), want)
}

func (c client) commit(token string, want int) {
	c.t.Helper()
	d := c.do("GET", "/config/draft", token, "", 200)
	c.do("POST", "/config/commit", token, jsonOf(c.t, map[string]any{"revision": d["revision"]}), want)
}

func add(coll string, items ...map[string]any) func(map[string]any) {
	return func(c map[string]any) {
		l, _ := c[coll].([]any)
		for _, i := range items {
			l = append(l, i)
		}
		c[coll] = l
	}
}

func ready(t *testing.T) (*Server, client, client, string) {
	t.Helper()
	s, net, local := newServer(t)
	net.do("POST", "/setup", "", `{"code":"`+s.SetupCode()+`","password":"`+pw+`"}`, 204)
	return s, net, local, net.signIn("admin", pw, "", 200)
}

func TestRoles(t *testing.T) {
	_, net, _, admin := ready(t)
	net.change(admin, 200, add("users",
		map[string]any{"name": "op", "role": "operator", "password": pw},
		map[string]any{"name": "eye", "role": "viewer", "password": pw},
		map[string]any{"name": "vpn-only", "password": pw},
		map[string]any{"name": "by-group", "password": pw}))
	net.change(admin, 200, add("groups", map[string]any{"name": "staff", "members": []string{"by-group"}, "role": "viewer"}))
	net.change(admin, 200, add("addresses", map[string]any{"name": "dyn", "type": "dynamic"}))
	net.commit(admin, 200)

	op, eye, vpn, group := net.signIn("op", pw, "", 200), net.signIn("eye", pw, "", 200), net.signIn("vpn-only", pw, "", 200), net.signIn("by-group", pw, "", 200)
	net.do("GET", "/config/running", vpn, "", 403)
	net.do("GET", "/config/running", group, "", 200)
	net.do("GET", "/config/running", eye, "", 200)
	net.do("DELETE", "/config/draft", eye, "", 403)
	net.do("POST", "/objects/dyn/entries", eye, `{"add":["1.1.1.1"]}`, 403)
	net.do("GET", "/audit", op, "", 403)
	// Recordings can hold private data. Asking about policies only reads.
	net.do("GET", "/tools/capture?interface=none", op, "", 403)
	net.do("GET", "/tools/capture?interface=none", admin, "", 422)
	net.do("POST", "/tools/policy-test", eye, `{"source":"x","destination":"y","protocol":"tcp"}`, 422)
	net.do("POST", "/tools/policy-test", vpn, `{"source":"x","destination":"y","protocol":"tcp"}`, 403)
	net.do("POST", "/tools/alert-test", eye, `{"name":"x"}`, 403)
	net.do("GET", "/status/connections", vpn, "", 403)
	net.do("POST", "/users/admin/password", op, `{"password":"taken over now"}`, 403)
	net.do("POST", "/users/admin/tokens", op, `{"name":"x"}`, 403)

	// An operator changes everything but who may do what.
	net.change(op, 200, func(c map[string]any) { c["system"].(map[string]any)["hostname"] = "edge" })
	net.commit(op, 200)
	net.change(op, 403, func(c map[string]any) { c["users"].([]any)[1].(map[string]any)["role"] = "admin" })
	net.change(op, 403, func(c map[string]any) { c["users"].([]any)[0].(map[string]any)["password"] = "taken over now" })
	net.change(op, 403, func(c map[string]any) { c["signIn"].(map[string]any)["sessionHours"] = 5 })
	net.change(admin, 200, func(c map[string]any) { c["users"].([]any)[2].(map[string]any)["disabled"] = true })
	net.commit(op, 403)
	net.commit(admin, 200)
	net.do("GET", "/config/running", eye, "", 401) // disabled, so out at once
	net.signIn("eye", pw, "", 403)
	net.signIn("eye", "wrong password", "", 401)
}

func TestOnlyAnAdministratorTakesAccessBack(t *testing.T) {
	_, net, _, admin := ready(t)
	net.change(admin, 200, add("users", map[string]any{"name": "op", "role": "operator", "password": pw}, map[string]any{"name": "eye", "role": "viewer", "password": pw}))
	net.commit(admin, 200)
	op := net.signIn("op", pw, "", 200)
	try := func(token string) {
		d := net.do("GET", "/config/draft", token, "", 200)
		net.do("POST", "/config/commit", token, jsonOf(t, map[string]any{"revision": d["revision"], "confirmMinutes": 5}), 200)
	}
	// Going back would give a user the access again that an administrator ended.
	net.change(admin, 200, func(c map[string]any) { c["users"].([]any)[2].(map[string]any)["disabled"] = true })
	try(admin)
	net.do("DELETE", "/config/confirm", op, "", 403)
	net.signIn("eye", pw, "", 403)
	net.do("DELETE", "/config/confirm", admin, "", 200)
	net.signIn("eye", pw, "", 200)
	net.do("DELETE", "/config/draft", admin, "", 200)
	net.change(op, 200, func(c map[string]any) { c["system"].(map[string]any)["hostname"] = "edge" })
	try(op)
	net.do("DELETE", "/config/confirm", op, "", 200)
}

func TestPasswordsAreNotKept(t *testing.T) {
	s, net, _, admin := ready(t)
	net.change(admin, 422, add("users", map[string]any{"name": "a", "password": "short"}))
	net.change(admin, 200, add("users", map[string]any{"name": "a", "password": "a readable one"}))
	net.commit(admin, 200)
	u, _ := model.User(s.engine.View(), "a")
	if !passwd.IsHash(model.Str(u.Password)) {
		t.Errorf("kept as %q", model.Str(u.Password))
	}
	d := net.do("GET", "/config/running", admin, "", 200)
	if text := jsonOf(t, d); strings.Contains(text, "$2a$") || !strings.Contains(text, model.SecretMask) {
		t.Error("the hash is shown")
	}
}

func TestCredentialsStayAfterRollback(t *testing.T) {
	s, net, _, admin := ready(t)
	first := s.engine.View()
	net.change(admin, 200, func(c map[string]any) { c["system"].(map[string]any)["hostname"] = "edge" })
	net.do("POST", "/password", admin, `{"current":"`+pw+`","new":"another long pw"}`, 204)
	d := net.do("GET", "/config/draft", admin, "", 200)
	if n := len(d["changes"].([]any)); n != 1 {
		t.Errorf("%d changes in the draft, want only the host name", n)
	}
	net.do("POST", "/config/commit", admin, jsonOf(t, map[string]any{"revision": d["revision"], "confirmMinutes": 5}), 200)
	net.do("POST", "/users/admin/tokens", admin, `{"name":"kept"}`, 200)
	net.do("DELETE", "/config/confirm", admin, "", 200)
	if host := s.engine.View().System.Hostname; host != first.System.Hostname {
		t.Fatalf("still %s", host)
	}
	net.signIn("admin", pw, "", 401)
	net.signIn("admin", "another long pw", "", 200)
	if u, _ := model.User(s.engine.View(), "admin"); u.Tokens == nil || len(*u.Tokens) != 1 {
		t.Error("the token is lost")
	}
	// The same after a restart, which reads the file.
	dir := filepath.Dir(s.auditPath())
	e, err := engine.Open(dir, nothing{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := model.User(e.View(), "admin"); !passwd.Check(model.Str(u.Password), "another long pw") {
		t.Error("the old password is back after a restart")
	}
	if h, _ := e.History(); h[0].User == "file" {
		t.Error("the file differs from the running version")
	}
}

func TestTwoFactor(t *testing.T) {
	_, net, _, admin := ready(t)
	now := time.Now() // once, because a new code starts every 30 seconds
	secret := net.do("POST", "/two-factor", admin, "", 200)["secret"].(string)
	net.do("PUT", "/two-factor", admin, `{"code":"000000"}`, 401)
	codes := net.do("PUT", "/two-factor", admin, `{"code":"`+passwd.Code(secret, now)+`"}`, 200)["codes"].([]any)
	r := net.do("POST", "/session", "", `{"username":"admin","password":"`+pw+`"}`, 401)
	if r["reason"] != "code-needed" {
		t.Errorf("answer %v", r)
	}
	// The code that turned it on is used up. The next one works once.
	net.signIn("admin", pw, `,"code":"`+passwd.Code(secret, now)+`"`, 401)
	next := `,"code":"` + passwd.Code(secret, now.Add(30*time.Second)) + `"`
	net.signIn("admin", pw, next, 200)
	net.signIn("admin", pw, next, 401)
	recovery := fmt.Sprintf(`,"code":%q`, codes[0])
	net.signIn("admin", pw, recovery, 200)
	net.signIn("admin", pw, recovery, 401)
	net.do("GET", "/status", admin, "", 200)
}

func TestRequiredTwoFactor(t *testing.T) {
	_, net, _, admin := ready(t)
	net.change(admin, 200, func(c map[string]any) { c["signIn"].(map[string]any)["requireTwoFactor"] = true })
	net.commit(admin, 200)
	net.do("GET", "/status", admin, "", 403)
	if s := net.do("GET", "/session", admin, "", 200); s["needsTwoFactor"] != true {
		t.Errorf("session %v", s)
	}
	net.do("POST", "/users/admin/tokens", admin, `{"name":"around"}`, 403)
	secret := net.do("POST", "/two-factor", admin, "", 200)["secret"].(string)
	net.do("PUT", "/two-factor", admin, `{"code":"`+passwd.Code(secret, time.Now())+`"}`, 200)
	net.do("GET", "/status", admin, "", 200)
}

func TestTokens(t *testing.T) {
	_, net, _, admin := ready(t)
	net.change(admin, 200, add("addresses", map[string]any{"name": "pods", "type": "dynamic"}))
	net.commit(admin, 200)
	tok := net.do("POST", "/users/admin/tokens", admin, `{"name":"k8s","role":"updater","days":3}`, 200)["token"].(string)
	net.do("POST", "/users/admin/tokens", admin, `{"name":"k8s"}`, 409)
	net.do("PUT", "/objects/pods/entries", tok, `{"entries":["10.1.0.0/16"]}`, 200)
	net.do("GET", "/config/running", tok, "", 403)
	net.do("POST", "/users/admin/tokens", tok, `{"name":"more"}`, 403)
	scrape := net.do("POST", "/users/admin/tokens", admin, `{"name":"prometheus","role":"metrics"}`, 200)["token"].(string)
	net.do("GET", "/metrics", scrape, "", 200)
	net.do("GET", "/status", scrape, "", 403)
	net.do("GET", "/config/running", scrape, "", 403)
	net.do("GET", "/metrics", tok, "", 403)
	net.do("GET", "/metrics", "", "", 401)
	net.do("DELETE", "/users/admin/tokens/k8s", admin, "", 204)
	net.do("PUT", "/objects/pods/entries", tok, `{"entries":[]}`, 401)
}

func TestAudit(t *testing.T) {
	s, net, _, admin := ready(t)
	net.signIn("my-secret-typed-as-name", pw, "", 401)
	net.change(admin, 200, func(c map[string]any) { c["system"].(map[string]any)["hostname"] = "edge" })
	net.commit(admin, 200)
	b, err := os.ReadFile(s.auditPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"unknown"`, "Replace the draft", "changed system hostname from kvguard to edge", `"address":"192.0.2.1"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s is not in\n%s", want, b)
		}
	}
	for _, bad := range []string{"my-secret", pw} {
		if strings.Contains(string(b), bad) {
			t.Errorf("%s is in the record", bad)
		}
	}
	es := s.audit.Read(audit.Query{Limit: 2, User: "admin"})
	if len(es) != 2 || es[0].Action != "Make the draft the running configuration" {
		t.Errorf("read %+v", es)
	}
}

func TestUsersOfEarlierVersions(t *testing.T) {
	dir := t.TempDir()
	h, _ := passwd.Hash(pw)
	p := filepath.Join(dir, "users.json")
	if err := os.WriteFile(p, []byte(jsonOf(t, map[string]any{"admin": map[string]any{"hash": []byte(h)}})), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := engine.Open(dir, nothing{}, func() model.Config { return engine.FirstConfig([]string{"a0", "b0"}) })
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(e, certs.New(dir, nil, func() {}), p, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.SetupCode() != "" {
		t.Error("asks for setup again")
	}
	client{t, s.Handler(false)}.signIn("admin", pw, "", 200)
}

func TestSignInTellsWhoUsesADevice(t *testing.T) {
	s, net, _, admin := ready(t)
	if n := len(s.engine.Identities().All(s.engine.View())); n != 0 {
		t.Fatalf("%d known although it is off", n)
	}
	net.change(admin, 200, func(c map[string]any) { c["signIn"].(map[string]any)["identifyDevices"] = true })
	net.commit(admin, 200)
	all := s.engine.Identities().All(s.engine.View())
	if len(all) != 1 || all[0].User != "admin" || all[0].Addr.String() != "192.0.2.1" {
		t.Fatalf("known: %+v", all)
	}
	net.do("DELETE", "/session", admin, "", 204)
	if n := len(s.engine.Identities().All(s.engine.View())); n != 0 {
		t.Error("still known after signing out")
	}
}
