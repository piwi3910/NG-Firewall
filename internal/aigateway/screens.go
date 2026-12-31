package aigateway

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"

	"github.com/piwi3910/NG-Firewall/internal/aigateway/front"
)

// ScreensPath is where the screens of the gateway are in our web interface.
const ScreensPath = "/ai-gateway/"

// screensPolicy lets our own pages show the screens.
const screensPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"

// passed are the only headers that go on to the gateway.
var passed = []string{"Accept", "Accept-Encoding", "Accept-Language", "If-Modified-Since", "If-None-Match", "Range", "User-Agent"}

func refuse(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": message}})
}

// Screens passes a request of user on to the screens of the gateway. They only
// show things: all settings are in the configuration of the firewall.
func (m *Manager) Screens(w http.ResponseWriter, r *http.Request, user string) {
	m.mu.Lock()
	on, s := m.config != nil, m.secrets
	m.mu.Unlock()
	if !on || s.Caller == "" {
		refuse(w, http.StatusNotFound, "The AI gateway is off")
		return
	}
	// Only plain paths, so that both sides mean the same by them.
	p := "/" + strings.TrimPrefix(r.URL.Path, ScreensPath)
	if r.URL.RawPath != "" || path.Clean(p) != strings.TrimSuffix(p, "/") && p != "/" {
		refuse(w, http.StatusBadRequest, "The address is not valid")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		refuse(w, http.StatusForbidden, "Change this in the settings of the firewall")
		return
	}
	target, _ := url.Parse(m.admin)
	w.Header().Del("Content-Security-Policy")
	(&httputil.ReverseProxy{
		Transport: m.http.Transport,
		ErrorLog:  slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		Rewrite: func(q *httputil.ProxyRequest) {
			q.Out.URL.Path = p
			q.SetURL(target)
			q.Out.Host = ""
			// Nothing that a browser says about who it is may get through, such as
			// our own cookie.
			q.Out.Header = http.Header{}
			for _, h := range passed {
				if v := q.In.Header.Get(h); v != "" {
					q.Out.Header.Set(h, v)
				}
			}
			q.Out.Header.Set(front.AdminHeader, signIn(s, user, "viewer"))
		},
		ModifyResponse: func(a *http.Response) error {
			a.Header.Del("Set-Cookie")
			a.Header.Del("X-Frame-Options")
			a.Header.Set("Content-Security-Policy", screensPolicy)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			refuse(w, http.StatusBadGateway, "The AI gateway is starting. Try again in a moment")
		},
	}).ServeHTTP(w, r)
}
