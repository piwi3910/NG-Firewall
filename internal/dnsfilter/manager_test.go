package dnsfilter

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// filter is a stand-in for the API of Nexora.
type filter struct {
	config document
	pushed int
	seen   *http.Request
	last   string // what our pages asked last
}

func (f *filter) digest() string { b, _ := json.Marshal(f.config); return fmt.Sprintf("%x", b) }

func (f *filter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.seen = r
	if f.page(w, r) {
		return
	}
	switch strings.TrimPrefix(r.URL.Path, "/dns-filter") {
	case "/api/v1/dns-config":
		if r.Method == http.MethodPut {
			var in struct {
				Config document `json:"config"`
				Digest string   `json:"if_digest"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Digest != f.digest() {
				refuse(w, http.StatusConflict, "config_changed", "changed")
				return
			}
			f.config = in.Config
			f.pushed++
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"digest": f.digest(), "config": f.config})
	case "/api/v1/upstreams/1":
		f.config.Upstreams = nil
		_ = json.NewDecoder(r.Body).Decode(&f.config.Upstreams)
	case "/api/v1/allowlist":
		_ = json.NewDecoder(r.Body).Decode(&f.config.Allowlist)
	default:
		w.Header().Set("Set-Cookie", "nexora=1")
		_, _ = io.WriteString(w, "page")
	}
}

// start gives a manager with a filter and a configuration that can change.
func start(t *testing.T) (*Manager, *filter, *model.Config) {
	t.Helper()
	f := &filter{}
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	m := New(t.TempDir())
	m.web = s.URL
	c := &model.Config{DnsFilter: &api.DnsFilter{Enabled: model.Ptr(true), Allow: &[]string{"good.example"}}}
	m.Change = func(_ context.Context, _, _ string, change func(*model.Config) error) error {
		n := model.Clone(*c)
		if err := change(&n); err != nil {
			return err
		}
		*c = n
		m.Running(n)
		return nil
	}
	m.Running(*c)
	settle(t, m)
	return m, f, c
}

func settle(t *testing.T, m *Manager) {
	t.Helper()
	now, err := m.read(t.Context())
	if err == nil {
		err = m.sync(t.Context(), now, "Nexora", false, false)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func allowed(c *model.Config) string { return strings.Join(model.List(c.DnsFilter.Allow), " ") }

func TestSync(t *testing.T) {
	m, f, c := start(t)
	if f.pushed != 1 || !f.config.ours() {
		t.Fatal("the settings were not sent")
	}
	settle(t, m)
	if f.pushed != 1 {
		t.Error("sent again without a change")
	}
	f.config.Allowlist = []string{"other.example"}
	settle(t, m)
	if allowed(c) != "other.example" {
		t.Error("a change in the filter was not saved:", allowed(c))
	}
	// If both changed, the configuration counts.
	c.DnsFilter.Allow = &[]string{"mine.example"}
	m.Running(*c)
	f.config.Allowlist = []string{"theirs.example"}
	settle(t, m)
	if allowed(c) != "mine.example" || f.config.Allowlist[0] != "mine.example" {
		t.Error("the configuration did not count:", allowed(c), f.config.Allowlist)
	}
}

// A filter that starts again from nothing must not empty the configuration.
func TestFilterLostItsSettings(t *testing.T) {
	m, f, c := start(t)
	f.config = document{}
	settle(t, m)
	if allowed(c) != "good.example" || len(f.config.Allowlist) != 1 {
		t.Fatal("the settings are lost:", allowed(c), f.config.Allowlist)
	}
	// The same if somebody uses the screens before we noticed.
	f.config = document{}
	w := httptest.NewRecorder()
	m.Screens(w, httptest.NewRequest(http.MethodPut, "/dns-filter/api/v1/allowlist", strings.NewReader(`["good.example","new.example"]`)), "kim", true)
	if w.Code != http.StatusOK || allowed(c) != "good.example new.example" || !f.config.ours() {
		t.Fatal(w.Code, w.Body, allowed(c), f.config)
	}
}

// Whoever removes the firewall from the servers does not look like a filter that
// lost its settings.
func TestOtherServers(t *testing.T) {
	m, f, c := start(t)
	put := func(body string) {
		w := httptest.NewRecorder()
		m.Screens(w, httptest.NewRequest(http.MethodPut, "/dns-filter/api/v1/upstreams/1", strings.NewReader(body)), "kim", true)
		if w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body)
		}
	}
	put(`[{"name":"quad9","protocol":"udp","address":"9.9.9.9:53","timeout_ms":2000,"enabled":true}]`)
	if l := model.Items(c.DnsFilter.Upstreams); len(l) != 1 || l[0].Name != "quad9" || !f.config.ours() || len(f.config.Upstreams) != 1 {
		t.Fatal("not saved:", l, f.config)
	}
	// A domain that was stopped is asked here, where nobody answers it.
	m.finds = []*api.DnsFind{{Domain: model.Ptr("evil.example"), StoppedUntil: model.Ptr(time.Now().Add(time.Hour)), Last: time.Now()}}
	c.DnsFilter.Suspicious = &api.DnsSuspicious{Action: model.Ptr(api.DnsSuspiciousActionBlock)}
	m.Running(*c)
	m.restop(t.Context())
	settle(t, m)
	if !slices.ContainsFunc(f.config.ForwardZones, func(z forwardZone) bool { return z.Domain == "evil.example" }) || c.DnsFilter.ForwardZones != nil {
		t.Error("not stopped:", f.config.ForwardZones)
	}
	put(`[]`)
	if c.DnsFilter.Upstreams != nil || len(f.config.Upstreams) != 1 || f.config.Upstreams[0].Name != ourUpstream || len(f.config.ForwardZones) != 0 {
		t.Error("without a server:", c.DnsFilter.Upstreams, f.config)
	}
}

func TestUndoneChange(t *testing.T) {
	m, f, c := start(t)
	m.Change = func(context.Context, string, string, func(*model.Config) error) error {
		return engine.Problems{{Path: []string{"dnsFilter"}, Message: "no"}}
	}
	w := httptest.NewRecorder()
	m.Screens(w, httptest.NewRequest(http.MethodPut, "/dns-filter/api/v1/allowlist", strings.NewReader(`["x"]`)), "kim", true)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "cannot be saved") {
		t.Error(w.Code, w.Body)
	}
	if allowed(c) != "good.example" || f.config.Allowlist[0] != "good.example" {
		t.Error("the change is still there:", allowed(c), f.config.Allowlist)
	}
}

func TestScreens(t *testing.T) {
	m, f, _ := start(t)
	do := func(method, path string, operate bool) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader("[]"))
		r.Header.Set("Cookie", "__Host-ngfw=secret")
		r.Header.Set("Authorization", "Bearer mine")
		for _, h := range []string{"X-Forwarded-User", "X-Remote-User", "Remote-Groups", "X-Forwarded-For", "X-Role"} {
			r.Header.Set(h, "admin")
		}
		m.Screens(w, r, "kim", operate)
		return w
	}
	w := do("GET", "/dns-filter/", false)
	if w.Code != 200 || w.Header().Get("Set-Cookie") != "" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'self'") {
		t.Error(w.Code, w.Header())
	}
	for h, v := range f.seen.Header {
		if h != "Authorization" && h != "Content-Length" && !slices.Contains(passed, h) {
			t.Error("the browser sent the filter", h, v)
		}
	}
	// Only we say who it is.
	who := func() string {
		_, rest, _ := strings.Cut(f.seen.Header.Get("Authorization"), ".")
		claims, _, _ := strings.Cut(rest, ".")
		b, _ := base64.RawURLEncoding.DecodeString(claims)
		var c struct {
			Name string `json:"preferred_username"`
			Role string `json:"role"`
		}
		_ = json.Unmarshal(b, &c)
		return c.Name + " " + c.Role
	}
	if who() != "kim viewer" {
		t.Error("the filter thinks it is", who())
	}
	do("GET", "/dns-filter/", true)
	if who() != "kim admin" {
		t.Error("the filter thinks it is", who())
	}
	for path, want := range map[string]int{
		"/dns-filter/api/v1/allowlist": 200, "/dns-filter/api/v1/dns-config": 403, "/dns-filter/api/v1/trust-anchors": 403,
		"/dns-filter/api/v1/users": 403, "/dns-filter/api/v1/allowlist/../users": 400, "/dns-filter/api/v1/filter-lists/a%2fb": 400,
	} {
		if w := do("PUT", path, true); w.Code != want {
			t.Error(path, w.Code, w.Body)
		}
	}
	for path, want := range map[string]int{
		"zones": 200, "dns-config": 403, "dns-config?include_secrets=true": 403, "users": 403, "users/1": 403, "api-tokens": 403, "join-tokens": 403, "%64ns-config": 400,
	} {
		if w := do("GET", "/dns-filter/api/v1/"+path, true); w.Code != want {
			t.Error("reading", path, w.Code, w.Body)
		}
	}
	for path, want := range map[string]int{
		"zones": 200, "zones/1": 200, "zones/1/records": 200, "zones/1/dnssec/rollovers/ds-published": 200, "rpz-zones/order": 200, "tsig-keys/1": 200, "dnssec/trust-anchors": 200, "odoh": 200, "zonesx": 403, "engines/1": 403, "zones/1/engine-group": 403,
	} {
		if w := do("PATCH", "/dns-filter/api/v1/"+path, true); w.Code != want {
			t.Error("changing", path, w.Code, w.Body)
		}
	}
	if w := do("PUT", "/dns-filter/api/v1/allowlist", false); w.Code != 403 {
		t.Error("a reader changed something", w.Code)
	}
	m.Blocked = func() string { return "wait" }
	if w := do("PUT", "/dns-filter/api/v1/allowlist", true); w.Code != 409 {
		t.Error("changed while a commit waits", w.Code)
	}
	m.Running(model.Config{})
	if w := do("GET", "/dns-filter/", true); w.Code != 404 {
		t.Error("the screens are there while the filter is off", w.Code)
	}
	var no undone
	if !errors.As(fmt.Errorf("x: %w", undone{engine.Problems{{Message: "m"}}}), &no) {
		t.Error("undone is not found")
	}
}

// The engine goes on without the manager, but then changes do not arrive.
func TestManagerOfTheFilterIsGone(t *testing.T) {
	m, _, _ := start(t)
	m.filtering, m.worked = true, true
	good := m.web
	ask := func(web string) {
		m.web = web
		_, err := m.read(t.Context())
		m.heard(err)
	}
	ask("http://127.0.0.1:1")
	if ok, err := m.Ready(t.Context()); !ok || err != nil {
		t.Error("a short break is a fault:", err)
	}
	m.silent = m.silent.Add(-2 * patience)
	ask("http://127.0.0.1:1")
	if _, err := m.Ready(t.Context()); err == nil || m.Status().Error == nil {
		t.Error("nobody hears that changes do not arrive")
	}
	ask(good)
	if ok, err := m.Ready(t.Context()); !ok || err != nil {
		t.Error("the fault stays:", err)
	}
}
