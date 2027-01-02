package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/central"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func centralBox(t *testing.T) (*Server, client, string) {
	t.Helper()
	dir := t.TempDir()
	m := central.New(dir, "test")
	e, err := engine.Open(dir, nothing{}, func() model.Config { return engine.FirstConfig([]string{"a0", "b0"}) }, m)
	if err != nil {
		t.Fatal(err)
	}
	m.Attach(e)
	s, err := New(e, certs.New(dir, nil, func() {}), filepath.Join(dir, "users.json"), "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Central = m
	m.API = s.CentralHandler()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	c := client{t, s.Handler(false)}
	c.do("POST", "/setup", "", `{"code":"`+s.SetupCode()+`","password":"`+pw+`"}`, 204)
	return s, c, c.signIn("admin", pw, "", 200)
}

func TestWorkingOnAManagedFirewall(t *testing.T) {
	server, hub, admin := centralBox(t)
	branch, there, local := centralBox(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	hub.change(admin, 200, add("users", map[string]any{"name": "op", "role": "operator", "password": pw}, map[string]any{"name": "eye", "role": "viewer", "password": pw}))
	hub.change(admin, 200, func(c map[string]any) {
		c["central"] = map[string]any{"role": "server", "port": port, "addresses": []string{fmt.Sprintf("127.0.0.1:%d", port)},
			"shared": []any{map[string]any{"name": "all", "all": true, "config": map[string]any{}}}}
	})
	hub.commit(admin, 200)
	op, eye := hub.signIn("op", pw, "", 200), hub.signIn("eye", pw, "", 200)
	hub.do("POST", "/central/invitations", op, `{"name":"b"}`, 403)
	code := hub.do("POST", "/central/invitations", admin, `{"name":"b"}`, 200)["code"].(string)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			break
		} else if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	there.do("POST", "/central/join", local, `{"code":"central join `+code+`"}`, 204)
	const api = "/central/firewalls/b/api"
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if _, err := server.Central.Transport("b"); err == nil {
			break
		}
	}

	hs := httptest.NewServer(hub.h)
	defer hs.Close()
	y, _, err := dialTerminal(t, hs.URL, "?firewall=b", admin, hs.URL)
	if err != nil {
		t.Fatal(err)
	}
	y.until("b> ")
	y.kind("configure\r")
	y.until("b# ")
	y.kind("set address from-hub type static value 192.0.2.9\r")
	y.until("b# ")
	if d := fmt.Sprint(there.do("GET", "/config/draft", local, "", 200)); !strings.Contains(d, "192.0.2.9") {
		t.Errorf("the terminal does not reach the other firewall: %s", y.seen.String())
	}
	if d := fmt.Sprint(hub.do("GET", "/config/draft", admin, "", 200)); strings.Contains(d, "192.0.2.9") {
		t.Error("the terminal changed the wrong firewall")
	}
	there.do("DELETE", "/config/draft", local, "", 200)

	// Only the firewall where somebody signed in opens one, also for a viewer there.
	hub.do("GET", api+"/terminal", admin, "", 403)
	q, _ := http.NewRequestWithContext(t.Context(), "GET", hs.URL+"/api/v1"+api+"/terminal", nil)
	q.Header = http.Header{"Authorization": {"Bearer " + admin}, "Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"AAAAAAAAAAAAAAAAAAAAAA=="}}
	if a, err := http.DefaultClient.Do(q); err != nil {
		t.Error(err)
	} else if a.Body.Close(); a.StatusCode != 403 {
		t.Errorf("a managed firewall opened a terminal by itself: %d", a.StatusCode)
	}
	z, _, err := dialTerminal(t, hs.URL, "?firewall=b", eye, hs.URL)
	if err != nil {
		t.Fatal(err)
	}
	z.until("b> ")
	z.kind("configure\r")
	z.until("b# ")
	z.kind("set address from-eye type static value 192.0.2.10\r")
	z.until("Your role does not allow this")

	if s := hub.do("GET", api+"/session", admin, "", 200); s["username"] != "admin (central)" || s["role"] != "admin" {
		t.Errorf("session: %v", s)
	}
	hub.do("GET", api+"/status/central", eye, "", 200)
	hub.do("DELETE", api+"/config/draft", eye, "", 403)
	hub.do("DELETE", api+"/config/draft", op, "", 200)
	hub.do("GET", api+"/audit", op, "", 403)
	hub.do("GET", api+"/audit", admin, "", 200)
	hub.do("GET", api+"/config/running", "", "", 401)
	// A token must not make another one, here or there.
	key := hub.do("POST", "/users/admin/tokens", admin, `{"name":"script"}`, 200)["token"].(string)
	hub.do("GET", api+"/config/running", key, "", 200)
	hub.do("POST", api+"/users/admin/tokens", key, `{"name":"more"}`, 403)
	// What the other firewall answers cannot run in a browser as a part of ours.
	page := httptest.NewRequest("GET", "https://fw/api/v1"+api+"/session", nil)
	page.Header.Set("Authorization", "Bearer "+admin)
	w := httptest.NewRecorder()
	hub.h.ServeHTTP(w, page)
	if p := w.Header().Values("Content-Security-Policy"); len(p) != 1 || !strings.HasPrefix(p[0], "default-src 'none'") {
		t.Errorf("policy for scripts: %q", p)
	}
	hub.do("GET", "/central/firewalls/other/api/status", admin, "", 404)

	// The firewall decides how far this goes.
	there.change(local, 200, func(c map[string]any) { c["central"].(map[string]any)["serverRole"] = "viewer" })
	there.commit(local, 200)
	if branch.Central.Rights() != model.Read|model.Metrics {
		t.Error("the limit is not in force")
	}

	// An operator fills shared configurations, but not with access rights.
	config := func(f func(map[string]any)) func(map[string]any) {
		return func(c map[string]any) {
			f(c["central"].(map[string]any)["shared"].([]any)[0].(map[string]any))
		}
	}
	hub.change(op, 200, config(func(s map[string]any) { s["config"].(map[string]any)["dns"] = map[string]any{"domain": "x.example"} }))
	hub.change(op, 403, config(func(s map[string]any) {
		s["config"].(map[string]any)["groups"] = []any{map[string]any{"name": "g", "role": "admin"}}
	}))
	hub.change(op, 403, config(func(s map[string]any) { s["all"] = false }))
	hub.change(op, 403, func(c map[string]any) { delete(c["central"].(map[string]any), "firewalls") })

	// A server with the next name of the product sends its own headers. Those of a
	// browser never count, because the server sends its own too.
	for _, x := range []struct {
		old, next string
		want      int
	}{{"", "1", 200}, {"", "", 403}, {"0", "15", 403}} {
		q := httptest.NewRequest("GET", "https://fw/api/v1/config/running", nil)
		q.Header.Set(rightsHeader, x.old)
		q.Header.Set(nextHeader(rightsHeader), x.next)
		w := httptest.NewRecorder()
		branch.CentralHandler().ServeHTTP(w, q)
		if w.Code != x.want {
			t.Errorf("rights %q and %q: %d", x.old, x.next, w.Code)
		}
	}

	// Nobody can pose as the server on the normal port.
	r := client{t, headerAdder{there.h}}
	r.do("GET", "/config/running", "", "", 401)
}

type headerAdder struct{ http.Handler }

func (h headerAdder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Header.Set(userHeader, "admin")
	r.Header.Set(rightsHeader, "15")
	h.Handler.ServeHTTP(w, r)
}
