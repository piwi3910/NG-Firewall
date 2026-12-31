package registry

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"nginx":                          "docker.io/library/nginx:latest",
		"docker.io/nginx:1.29":           "docker.io/library/nginx:1.29",
		"grafana/grafana:12.1.0":         "docker.io/grafana/grafana:12.1.0",
		"ghcr.io/home/assistant:2026.12": "ghcr.io/home/assistant:2026.12",
		"registry:5000/a":                "registry:5000/a:latest",
		"docker.io/a/b:1@sha256:ab":      "docker.io/a/b:1@sha256:ab",
		"docker.io/a/b@sha256:ab":        "docker.io/a/b@sha256:ab",
	} {
		if got, err := Parse(in); err != nil || got.String() != want {
			t.Errorf("%s: %s %v", in, got, err)
		}
	}
}

func TestNewest(t *testing.T) {
	tags := []string{"1.29", "1.30", "1.9", "2.0", "1.31-alpine", "1.30.1", "latest", "1", "99999999999999999999.1"}
	for in, want := range map[string]string{"1.29": "1.30", "1.29-alpine": "1.31-alpine", "1.30.0": "1.30.1", "1": "1", "latest": "latest", "2.0": "2.0"} {
		if got := Newest(in, tags, nil); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if got := Newest("1.29", tags, func(string) bool { return false }); got != "1.29" {
		t.Error(got)
	}
}

func TestNewer(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	var s *httptest.Server
	s = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if !strings.HasPrefix(r.URL.Query().Get("scope"), "repository:me/") {
				t.Error(r.URL)
			}
			fmt.Fprint(w, `{"token":"open"}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer open" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+s.URL+`/token",service="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v2/me/app/tags/list":
			if r.URL.Query().Get("last") == "" {
				w.Header().Set("Link", `</v2/me/app/tags/list?last=1.1&n=1000>; rel="next"`)
				fmt.Fprint(w, `{"tags":["1.0","1.1"]}`)
			} else {
				fmt.Fprint(w, `{"tags":["1.2","2.0"]}`)
			}
		case "/v2/me/app/manifests/1.2":
			w.Header().Set("Docker-Content-Digest", digest)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer s.Close()
	c := &Client{HTTP: s.Client(), Scheme: "http"}
	i, _ := Parse(strings.TrimPrefix(s.URL, "http://") + "/me/app:1.0")
	got, err := c.Newer(t.Context(), i, nil)
	if err != nil || got.Tag != "1.2" || got.Digest != digest {
		t.Errorf("%v %v", got, err)
	}
	i.Repository = "me/secret"
	if _, err := c.Newer(t.Context(), i, nil); err == nil {
		t.Error("a private image has no error")
	}
}
