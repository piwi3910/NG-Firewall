package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/audit"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

type typist struct {
	t       *testing.T
	conn    *websocket.Conn
	seen    strings.Builder
	changed int
}

func (y *typist) kind(s string) {
	y.t.Helper()
	if err := y.conn.Write(y.t.Context(), websocket.MessageBinary, []byte(s)); err != nil {
		y.t.Fatal(err)
	}
}

// read waits for more, or says why the terminal closed.
func (y *typist) read() error {
	ctx, cancel := context.WithTimeout(y.t.Context(), 20*time.Second)
	defer cancel()
	k, b, err := y.conn.Read(ctx)
	switch {
	case err != nil:
	case k == websocket.MessageText:
		y.changed++
	default:
		y.seen.Write(b)
	}
	return err
}

// until reads on until the screen shows something new.
func (y *typist) until(what string) {
	y.t.Helper()
	for from := y.seen.Len(); !strings.Contains(y.seen.String()[from:], what); {
		if err := y.read(); err != nil {
			y.t.Fatalf("no %q: %v in %q", what, err, y.seen.String())
		}
	}
}

func (y *typist) closed(want websocket.StatusCode) {
	y.t.Helper()
	var err error
	for err == nil {
		err = y.read()
	}
	if websocket.CloseStatus(err) != want {
		y.t.Error("it closed with", err)
	}
}

func dialTerminal(t *testing.T, to, query, token, origin string) (*typist, *http.Response, error) {
	o := &websocket.DialOptions{HTTPHeader: http.Header{"Cookie": {cookieName + "=" + token}}}
	if origin != "" {
		o.HTTPHeader.Set("Origin", origin)
	}
	conn, r, err := websocket.Dial(t.Context(), to+"/api/v1/terminal"+query, o)
	if err == nil {
		t.Cleanup(func() { _ = conn.CloseNow() })
	}
	return &typist{t: t, conn: conn}, r, err
}

func TestTerminal(t *testing.T) {
	s, net, local := newServer(t)
	h := httptest.NewServer(net.h)
	defer h.Close()
	for name, role := range map[string]api.Role{"ann": api.RoleAdmin, "vic": api.RoleViewer, "obi": api.RoleUpdater} {
		if err := s.engine.EditUsers(func(u *[]api.User) error {
			*u = append(*u, api.User{Name: name, Role: model.Ptr(role)})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.auth.SetPassword(name, "a long password"); err != nil {
			t.Fatal(err)
		}
	}
	sign := func(name string) string {
		return net.do("POST", "/session", "", `{"username":"`+name+`","password":"a long password"}`, 200)["token"].(string)
	}
	dial := func(token, origin string) (*typist, *http.Response, error) {
		return dialTerminal(t, h.URL, "", token, origin)
	}
	refused := func(why, token, origin string, want int) {
		t.Helper()
		if _, r, err := dial(token, origin); err == nil || r == nil || r.StatusCode != want {
			t.Errorf("%s: %v %v", why, r, err)
		}
	}
	ann := sign("ann")
	refused("a stranger", "", "", 401)
	refused("who may only fill objects", sign("obi"), "", 403)
	refused("a page on another port", ann, h.URL+"1", 403)
	refused("a page of somebody else", ann, "https://example.com", 403)
	net.do("GET", "/terminal", ann, "", 426)
	local.do("GET", "/terminal", "", "", 403)

	y, _, err := dial(ann, h.URL)
	if err != nil {
		t.Fatal(err)
	}
	y.until("> ")
	if err := y.conn.Write(t.Context(), websocket.MessageText, []byte(`{"cols":200,"rows":50}`)); err != nil {
		t.Fatal(err)
	}
	y.kind("show status\r")
	y.until("Software")
	y.until("> ")
	y.kind("configure\r")
	y.until("# ")
	if y.changed != 0 {
		t.Error("looking changed something")
	}
	y.kind("set address printer type static value 192.0.2.7\r")
	y.until("# ")
	d, _ := json.Marshal(net.do("GET", "/config/draft", ann, "", 200))
	if !strings.Contains(string(d), "192.0.2.7") {
		t.Errorf("the draft has no printer: %s", y.seen.String())
	}
	y.kind("load /etc/passwd\r")
	y.until("files are not available here")
	y.until("# ")
	if y.changed != 1 {
		t.Errorf("told %d changes", y.changed)
	}
	y.kind("exit\r")
	y.until("> ")
	y.kind("exit\r")
	y.closed(websocket.StatusNormalClosure)

	// Every command has the rights of the user as they are now.
	vic := sign("vic")
	v, _, err := dial(vic, h.URL)
	if err != nil {
		t.Fatal(err)
	}
	v.until("> ")
	v.kind("configure\r")
	v.until("# ")
	v.kind("set address x type static value 192.0.2.8\r")
	v.until("Your role does not allow this")
	net.do("DELETE", "/session", vic, "", 204)
	v.kind("show address\r")
	v.until("Sign in first")
	v.closed(websocket.StatusPolicyViolation)
	// A token has no more rights than it was given, and its terminal ends with it.
	made := net.do("POST", "/users/ann/tokens", ann, `{"name":"look","role":"viewer"}`, 200)["token"].(string)
	conn, _, err := websocket.Dial(t.Context(), h.URL+"/api/v1/terminal", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + made}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.CloseNow() }()
	k := &typist{t: t, conn: conn}
	k.until("> ")
	k.kind("configure\r")
	k.until("# ")
	k.kind("set address x type static value 192.0.2.8\r")
	k.until("Your role does not allow this")
	// Nor does one outlive the role of its user.
	w, _, err := dial(sign("vic"), h.URL)
	if err != nil {
		t.Fatal(err)
	}
	w.until("> ")
	net.do("DELETE", "/users/ann/tokens/look", ann, "", 204)
	if err := s.engine.EditUsers(func(u *[]api.User) error {
		for i := range *u {
			if (*u)[i].Name == "vic" {
				(*u)[i].Role = model.Ptr(api.RoleUpdater)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	k.closed(websocket.StatusPolicyViolation)
	w.closed(websocket.StatusPolicyViolation)
	found := false
	for _, e := range s.audit.Read(audit.Query{Limit: 100, User: "ann"}) {
		found = found || e.Action == "Open a terminal" && e.Ok
	}
	if !found {
		t.Error("the record has no terminal")
	}
	if n := s.terminals.Load(); n != 0 {
		time.Sleep(time.Second)
		if n = s.terminals.Load(); n != 0 {
			t.Errorf("%d terminals are left", n)
		}
	}
}
