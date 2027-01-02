package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// The web interface moves while it runs, and connections of before go on.
func TestDoorMoves(t *testing.T) {
	d := NewDoor("")
	first, second := freePort(t), freePort(t)
	if err := d.Open(first); err != nil {
		t.Fatal(err)
	}
	moved := make(chan struct{}, 1)
	d.Moved(func() { moved <- struct{}{} })
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "here") })}
	go func() { _ = srv.Serve(d) }()
	defer srv.Close()
	old := &http.Client{Transport: &http.Transport{}}
	get := func(c *http.Client, port int) error {
		r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, r.Body)
		_ = r.Body.Close()
		return err
	}
	if err := get(old, first); err != nil {
		t.Fatal(err)
	}

	// Something else has the port, so it stays where it is.
	other, err := net.Listen("tcp", fmt.Sprintf(":%d", second))
	if err != nil {
		t.Fatal(err)
	}
	var c model.Config
	c.System.WebPort = &second
	d.Running(c)
	time.Sleep(50 * time.Millisecond)
	if err := get(&http.Client{Transport: &http.Transport{}}, first); err != nil {
		t.Error("gone from the port of before: ", err)
	}
	_ = other.Close()
	select {
	case <-moved:
	case <-time.After(10 * time.Second):
		t.Fatal("it did not move")
	}
	if err := get(&http.Client{Transport: &http.Transport{}}, second); err != nil {
		t.Error(err)
	}
	if err := get(old, first); err != nil {
		t.Error("the connection of before broke: ", err)
	}
	if err := get(&http.Client{Transport: &http.Transport{}}, first); err == nil {
		t.Error("still on the port of before")
	}
}

func TestRedirectToWeb(t *testing.T) {
	ask := func(method, url string, head ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, url, nil)
		for i := 0; i < len(head); i += 2 {
			r.Header.Set(head[i], head[i+1])
		}
		w := httptest.NewRecorder()
		toWeb(func() int { return 4443 }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "API"+r.Header.Get("Cookie"))
		})).ServeHTTP(w, r)
		return w
	}
	for url, want := range map[string]string{
		"https://fw.example.com/policies?a=b%20c": "https://fw.example.com:4443/policies?a=b%20c",
		"https://192.168.1.1:443/":                "https://192.168.1.1:4443/",
		"https://[fd00::1]/certificate":           "https://[fd00::1]:4443/certificate",
		"https://fw/api/v1/status":                "https://fw:4443/api/v1/status",
		"https://fw//evil.example.com/":           "https://fw:4443//evil.example.com/",
	} {
		// 308 keeps the method and the body, such as the answer of a SAML service.
		w := ask("POST", url)
		if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v", url, w.Code, w.Header())
		}
	}
	if w := ask("GET", "https://fw/api/v1/status"); !strings.Contains(w.Body.String(), `{"message":"The API is at https://fw:4443/api/v1.`) {
		t.Error(w.Body)
	}
	// Programs from before keep working. The session of a browser does not count here.
	if w := ask("PUT", "https://fw/api/v1/objects/web/entries", "Authorization", "Bearer key", "Cookie", "__Host-ngfw=x"); w.Code != http.StatusOK || w.Body.String() != "API" {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := ask("GET", "https://fw/policies", "Authorization", "Bearer key"); w.Code != http.StatusPermanentRedirect {
		t.Error(w.Code)
	}
	for path, want := range map[string]int{"/mcp": 200, "/oauth/token": 200, consentPath: 308} {
		if w := ask("POST", "https://fw"+path); w.Code != want {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	// A page that was open before looks for a newer program, and offers to load it.
	if w := ask("GET", "https://fw/", "Sec-Fetch-Mode", "cors"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `type="module"`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := ask("GET", "https://fw/", "Sec-Fetch-Mode", "navigate"); w.Code != http.StatusPermanentRedirect {
		t.Error(w.Code)
	}
}
