package dnsfilter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// ScreensPath is where the screens of the filter are in our web interface.
const ScreensPath = "/dns-filter/"

// The screens can change what the configuration of the firewall has. All other
// settings of the filter follow from the firewall, or have no use here.
var changeable = regexp.MustCompile(`^/api/v1/(filter-lists(/[^/]+(/refresh)?)?|filter-categories/[^/]+|allowlist|safe-search|policy-groups(/[^/]+)?|rewrites(/[^/]+)?|upstreams(/[^/]+)?|forward-zones(/[^/]+)?|resolver-settings|resolution|dnssec/settings|access-control|` +
	`dnssec/(negative-)?trust-anchors(/[^/]+)?|rpz-zones(/.+)?|catalog-zones(/[^/]+)?|odoh|zones(/[^/]+(/(views|records|import|refresh|transfer-keys|dnssec)(/.+)?)?)?|tsig-keys(/[^/]+)?)$`)

// kept is what nobody may read through the screens: secrets, and accounts that
// the firewall does not use.
var kept = regexp.MustCompile(`^/api/v1/(dns-config|users|api-tokens|join-tokens)(/|$)`)

// screensPolicy lets our own pages show the screens.
const screensPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'self'; base-uri 'none'; form-action 'self'"

// passed are the only headers that go on to the filter.
var passed = []string{"Accept", "Accept-Encoding", "Accept-Language", "Content-Type", "If-Modified-Since", "If-None-Match", "Range", "User-Agent"}

const maxChange = 4 << 20

func refuse(w http.ResponseWriter, code int, name, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": name, "message": message})
}

// Screens passes a request of user on to the filter. A user who may operate
// the firewall can change settings. Each change is committed before the answer
// goes out, so the configuration always has it.
func (m *Manager) Screens(w http.ResponseWriter, r *http.Request, user string, operate bool) {
	if m.settings() == nil {
		refuse(w, http.StatusNotFound, "off", "DNS filtering is off")
		return
	}
	// Only plain paths, so that both sides mean the same by them.
	p := "/" + strings.TrimPrefix(r.URL.Path, ScreensPath)
	if r.URL.RawPath != "" || path.Clean(p) != strings.TrimSuffix(p, "/") && p != "/" {
		refuse(w, http.StatusBadRequest, "bad_request", "The address is not valid")
		return
	}
	role := "viewer"
	if operate {
		role = "admin" // the filter lets only administrators change keys
	}
	if kept.MatchString(p) {
		refuse(w, http.StatusForbidden, "forbidden", "The firewall does not show this")
		return
	}
	change := r.Method != http.MethodGet && r.Method != http.MethodHead
	terms := false
	if change {
		switch {
		case !operate:
			refuse(w, http.StatusForbidden, "forbidden", "Your role does not allow this")
			return
		case !changeable.MatchString(p):
			refuse(w, http.StatusForbidden, "forbidden", "The firewall sets this. Change it in the settings of the firewall")
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxChange))
		if err != nil {
			refuse(w, http.StatusRequestEntityTooLarge, "too_large", "The change is too large")
			return
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
		var body struct {
			Terms bool `json:"acknowledge_license"`
		}
		_ = json.Unmarshal(b, &body)
		terms = body.Terms
		m.work.Lock()
		defer m.work.Unlock()
		// What was changed before must be settled, or it would count as part
		// of this change.
		now, err := m.read(r.Context())
		if err == nil {
			err = m.sync(r.Context(), now, "Nexora", false, false)
		}
		if err != nil {
			refuse(w, http.StatusConflict, "conflict", sentence(err.Error()))
			return
		}
		if reason := m.Blocked(); reason != "" {
			refuse(w, http.StatusConflict, "conflict", reason)
			return
		}
	}
	target, _ := url.Parse(m.web)
	w.Header().Del("Content-Security-Policy")
	proxy := &httputil.ReverseProxy{
		Transport: m.http.Transport,
		ErrorLog:  slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		Rewrite: func(q *httputil.ProxyRequest) {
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
			q.Out.Header.Set("Authorization", "Bearer "+m.token(user, role))
		},
		ModifyResponse: func(a *http.Response) error {
			a.Header.Del("Set-Cookie")
			a.Header.Del("X-Frame-Options")
			a.Header.Set("Content-Security-Policy", screensPolicy)
			if !change || a.StatusCode >= 300 {
				return nil
			}
			ctx := context.WithoutCancel(a.Request.Context()) // a browser that leaves must not stop it halfway
			now, err := m.read(ctx)
			if err != nil {
				return err
			}
			return m.sync(ctx, now, user, terms, true)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var no undone
			if errors.As(err, &no) {
				refuse(w, http.StatusUnprocessableEntity, "validation_failed", sentence(no.Error()))
				return
			}
			if change {
				slog.Error("a change in the screens of the DNS filter failed", "user", user, "error", err)
				refuse(w, http.StatusBadGateway, "unavailable", "The change could not be saved: "+err.Error())
				return
			}
			refuse(w, http.StatusBadGateway, "unavailable", "The DNS filter is starting. Try again in a moment")
		},
	}
	proxy.ServeHTTP(w, r)
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
