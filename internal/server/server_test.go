package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
	"github.com/azrtydxb/Kuvryn-Guard/internal/update"
)

type nothing struct{}

func (nothing) Check(context.Context, render.Rendered) error       { return nil }
func (nothing) Rules(context.Context, render.Rendered) error       { return nil }
func (nothing) Apply(context.Context, render.Rendered) error       { return nil }
func (nothing) ApplyFiles(context.Context, render.Rendered) error  { return nil }
func (nothing) Elements(context.Context, string) ([]string, error) { return nil, nil }
func (nothing) UpdateSets(context.Context, string) error           { return nil }

type client struct {
	t *testing.T
	h http.Handler
}

func (c client) do(method, path, token, body string, want int) map[string]any {
	c.t.Helper()
	r := httptest.NewRequest(method, "https://fw/api/v1"+path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	if w.Code != want {
		c.t.Fatalf("%s %s: %d, want %d: %s", method, path, w.Code, want, w.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func newServer(t *testing.T) (*Server, client, client) {
	t.Helper()
	dir := t.TempDir()
	e, err := engine.Open(dir, nothing{}, func() model.Config { return engine.FirstConfig([]string{"a0", "b0"}) })
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(e, certs.New(dir, nil, func() {}), filepath.Join(dir, "users.json"), "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.inUse.Ask = func(context.Context, string, []netip.Addr) (map[netip.Addr]string, error) { return nil, nil }
	s.Reports = NewReports(filepath.Join(dir, "reports"), filepath.Join(dir, "sent"))
	s.Traffic, _ = traffic.Open(dir)
	return s, client{t, s.Handler(false)}, client{t, s.Handler(true)}
}

func TestNothingWithoutSignIn(t *testing.T) {
	_, net, local := newServer(t)
	for _, p := range []string{"/config/running", "/config/draft", "/config/history", "/status", "/objects", "/session"} {
		net.do("GET", p, "", "", 401)
		net.do("GET", p, "made-up", "", 401)
	}
	net.do("POST", "/config/commit", "", `{"revision":0}`, 401)
	// The local socket is only for root.
	local.do("GET", "/config/running", "", "", 200)
}

func TestSetupAndPassword(t *testing.T) {
	s, net, _ := newServer(t)
	net.do("POST", "/setup", "", `{"code":"wrong","password":"long enough pw"}`, 403)
	net.do("POST", "/setup", "", `{"code":"`+s.SetupCode()+`","password":"short"}`, 422)
	net.do("POST", "/setup", "", `{"code":"`+s.SetupCode()+`","password":"long enough pw"}`, 204)
	if s.SetupCode() != "" {
		t.Error("the setup code still works")
	}
	net.do("POST", "/session", "", `{"username":"admin","password":"nope"}`, 401)
	a := net.do("POST", "/session", "", `{"username":"admin","password":"long enough pw"}`, 200)["token"].(string)
	b := net.do("POST", "/session", "", `{"username":"admin","password":"long enough pw"}`, 200)["token"].(string)
	net.do("GET", "/status", a, "", 200)
	net.do("POST", "/password", a, `{"current":"long enough pw","new":"another long pw"}`, 204)
	net.do("GET", "/status", a, "", 200)
	net.do("GET", "/status", b, "", 401)
	net.do("DELETE", "/session", a, "", 204)
	net.do("GET", "/status", a, "", 401)
}

func TestBadBodies(t *testing.T) {
	_, _, local := newServer(t)
	local.do("PUT", "/config/draft", "", `{"revision":0,"config":{"zones":"x"}}`, 400)
	local.do("PUT", "/config/draft", "", `not json`, 400)
	local.do("GET", "/nowhere", "", "", 404)
}

func TestCookieNeedsSameSite(t *testing.T) {
	s, net, _ := newServer(t)
	net.do("POST", "/setup", "", `{"code":"`+s.SetupCode()+`","password":"long enough pw"}`, 204)
	r := httptest.NewRequest("POST", "https://fw/api/v1/session", strings.NewReader(`{"username":"admin","password":"long enough pw"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	net.h.ServeHTTP(w, r)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != "/" {
		t.Fatalf("cookies: %v", cookies)
	}
	// The screens of the DNS filter use the same session.
	for want, cookie := range map[int]bool{http.StatusNotFound: true, http.StatusUnauthorized: false} {
		r = httptest.NewRequest("GET", "https://fw/dns-filter/", nil)
		if cookie {
			r.AddCookie(cookies[0])
		}
		w = httptest.NewRecorder()
		net.h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("the screens answered %d, not %d", w.Code, want)
		}
	}
	for method, path := range map[string]string{"DELETE": "/api/v1/config/draft", "PUT": "/dns-filter/api/v1/allowlist"} {
		for header, value := range map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://other.example"} {
			r = httptest.NewRequest(method, "https://fw"+path, strings.NewReader("{}"))
			r.AddCookie(cookies[0])
			r.Header.Set(header, value)
			w = httptest.NewRecorder()
			net.h.ServeHTTP(w, r)
			if w.Code != 403 {
				t.Errorf("a request from another site to %s got %d", path, w.Code)
			}
		}
	}
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (s *Server) auditPath() string { return s.audit.Path() }

func TestPowerAndBackupNeedAnAdministrator(t *testing.T) {
	s, _, local := newServer(t)
	s.Updates = update.NewManager(false)
	local.do("POST", "/system/power", "", `{"action":"restart"}`, 409)
	done := make(chan string, 1)
	s.Power = func(verb string) error { done <- verb; return nil }
	local.do("POST", "/system/power", "", `{"action":"explode"}`, 422)
	local.do("POST", "/system/power", "", `{"action":"shut-down"}`, 202)
	if v := <-done; v != "poweroff" {
		t.Error(v)
	}
	a := local.do("POST", "/config/backup", "", `{"password":"a long password"}`, 200)
	b, _ := json.Marshal(map[string]any{"text": a["text"], "password": "a long password"})
	if d := local.do("PUT", "/config/draft/file", "", string(b), 200); len(d["changes"].([]any)) != 0 {
		t.Error(d["changes"])
	}
	local.do("PUT", "/config/draft/file", "", `{"text":"nonsense"}`, 422)
	if needs["ControlPower"] != model.Manage || needs["BackupConfig"] != model.Manage {
		t.Error("others than administrators can do this")
	}
}

func TestUpdatesNeedAnAdministrator(t *testing.T) {
	s, net, local := newServer(t)
	s.Updates = update.NewManager(false)
	net.do("PUT", "/updates/file", "", "x", 401)
	if a := local.do("GET", "/status/updates", "", "", 200); a["supported"] != false {
		t.Errorf("a test cannot update itself: %v", a)
	}
	if a := local.do("GET", "/status/drives", "", "", 200); a["supported"] != false {
		t.Error(a)
	}
	local.do("POST", "/drives/mirror", "", `{"drive":"sdb"}`, 422)
	local.do("POST", "/drives/remove", "", `{"drive":"sdb"}`, 422)
	local.do("POST", "/updates/start", "", `{"system":"b"}`, 409)
	local.do("POST", "/updates/install", "", `{"source":"uploaded"}`, 409)
	local.do("POST", "/updates/synchronize", "", "", 409)
	if needs["UploadUpdate"] != model.Manage || needs["InstallUpdate"] != model.Manage || needs["StartSystem"] != model.Manage || needs["SynchronizeSystem"] != model.Manage || needs["MirrorDrive"] != model.Manage || needs["RemoveDrive"] != model.Manage {
		t.Error("others than administrators can change the software")
	}
}
