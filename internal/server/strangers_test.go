package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) {
	u.t.Error("the body was read")
	return 0, http.ErrBodyReadAfterClose
}

// Every operation of the API that is not for strangers refuses them, without
// looking at what they send.
func TestStrangersGetNothing(t *testing.T) {
	_, net, _ := newServer(t)
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			ID string `yaml:"operationId"`
		}
	}
	if err := yaml.Unmarshal(b, &spec); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for path, methods := range spec.Paths {
		for method, op := range methods {
			if op.ID == "" {
				continue
			}
			id := strings.ToUpper(op.ID[:1]) + op.ID[1:]
			if slices.Contains(open, id) {
				seen++
				if !openPath("/api/v1" + path) {
					t.Errorf("nobody reaches %s, which is open", id)
				}
				continue
			}
			p := regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "1")
			var body unread
			body.t = t
			r := httptest.NewRequest(strings.ToUpper(method), "https://fw/api/v1"+p, nil)
			if path != "/session" { // small, and the same address as signing in
				r = httptest.NewRequest(strings.ToUpper(method), "https://fw/api/v1"+p, body)
			}
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			net.h.ServeHTTP(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s answers a stranger with %d: %s", method, path, w.Code, w.Body)
			}
		}
	}
	if seen != len(open) {
		t.Errorf("found %d open operations of %d", seen, len(open))
	}
}

func TestStrangersCannotFillTheMemory(t *testing.T) {
	_, net, _ := newServer(t)
	big := `{"username":"` + strings.Repeat("x", maxSmall) + `","password":"x"}`
	for _, p := range []string{"/session", "/setup"} {
		r := httptest.NewRequest("POST", "https://fw/api/v1"+p, strings.NewReader(big))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		net.h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s took %d bytes: %d", p, len(big), w.Code)
		}
	}
}
