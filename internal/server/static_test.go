package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"
)

// A browser must notice every other version, also an earlier one.
func TestTheStartPageOfAnotherVersion(t *testing.T) {
	now := time.Now()
	web := fstest.MapFS{"index.html": {Data: []byte("new"), ModTime: now}, "assets/a.js": {Data: []byte("a"), ModTime: now}}
	s := &Server{web: web}
	get := func(path, tag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("If-None-Match", tag)
		r.Header.Set("If-Modified-Since", now.UTC().Format(http.TimeFormat))
		w := httptest.NewRecorder()
		s.static().ServeHTTP(w, r)
		return w
	}
	tag := get("/", "").Header().Get("ETag")
	if w := get("/policies", tag); tag == "" || w.Code != http.StatusNotModified {
		t.Errorf("the same page gave %d with %q", w.Code, tag)
	}
	web["index.html"] = &fstest.MapFile{Data: []byte("old"), ModTime: now.Add(-time.Hour)}
	if w := get("/policies", tag); w.Code != http.StatusOK || w.Body.String() != "old" {
		t.Errorf("another page gave %d %q", w.Code, w.Body)
	}
}
