package portal_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/portal"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

func TestFiles(t *testing.T) {
	w := start(t, nowhere)
	anna, bert := w.signIn("anna"), w.signIn("bert")
	dir := t.TempDir()
	c, err := w.dial("/api/files?name=web", anna, w.url)
	if err != nil {
		t.Fatal(err)
	}
	_, b, err := c.Read(t.Context())
	var hello struct{ Key, Home string }
	if err != nil || json.Unmarshal(b, &hello) != nil || len(hello.Key) < 26 || !strings.HasPrefix(hello.Home, "/") {
		t.Fatalf("%s %v", b, err)
	}
	ask := func(method, token, more, at string, body io.Reader, head ...string) (int, string, http.Header) {
		t.Helper()
		r, _ := http.NewRequest(method, w.url+"/api/files/"+hello.Key+more+url.QueryEscape(at), body)
		r.Header.Set(render.PortalToken, token)
		for i := 0; i < len(head); i += 2 {
			r.Header.Set(head[i], head[i+1])
		}
		a, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Body.Close()
		b, _ := io.ReadAll(a.Body)
		return a.StatusCode, string(b), a.Header
	}
	big := bytes.Repeat([]byte("0123456789abcdef"), 200_000)
	file := filepath.Join(dir, `a "b" é.bin`)
	content, do := "/content?path=", "?path="
	for _, x := range []struct {
		what, method, more, at, body string
		want                         int
	}{
		{"upload", "PUT", content, file, string(big), 204},
		{"upload over it", "PUT", content, file, "x", 409},
		{"replace", "PUT", "/content?replace=1&path=", file, string(big[:1_000_000]), 204},
		{"upload to nowhere", "PUT", content, dir + "/no/x", "x", 404},
		{"upload over a folder", "PUT", "/content?replace=1&path=", dir, "x", 409},
		{"make a folder", "POST", do, dir + "/sub", `{"do":"folder"}`, 204},
		{"rename", "POST", do, file, `{"do":"rename","to":"` + dir + `/sub/c"}`, 204},
		{"delete a full folder", "POST", do, dir + "/sub", `{"do":"delete"}`, 409},
		{"rename over something", "POST", do, dir + "/sub/c", `{"do":"rename","to":"` + dir + `/sub"}`, 409},
		{"something else", "POST", do, dir, `{"do":"format"}`, 400},
		{"half a path", "GET", do, "etc", "", 400},
		{"download a folder", "GET", content, dir, "", 400},
		{"download nothing", "GET", content, dir + "/none", "", 404},
	} {
		if got, body, _ := ask(x.method, anna, x.more, x.at, strings.NewReader(x.body)); got != x.want {
			t.Errorf("%s: %d %s", x.what, got, body)
		}
	}
	if err := os.Symlink(dir+"/sub", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	status, body, _ := ask("GET", anna, do, dir, nil)
	var f portal.Folder
	if json.Unmarshal([]byte(body), &f) != nil || status != 200 || len(f.Entries) != 2 || !f.Entries[0].Folder || !f.Entries[0].Link || f.Entries[1].Name != "sub" {
		t.Errorf("list: %d %s", status, body)
	}
	status, body, head := ask("GET", anna, content, dir+"/sub/c", nil)
	if status != 200 || body != string(big[:1_000_000]) || head.Get("Content-Disposition") != "attachment; filename=c" || head.Get("Content-Type") != "application/octet-stream" {
		t.Errorf("download: %d, %d bytes, %v", status, len(body), head)
	}
	if status, _, _ := ask("POST", anna, do, dir+"/link", strings.NewReader(`{"do":"delete"}`)); status != 204 {
		t.Error("a link is not deleted:", status)
	}
	if _, err := os.Stat(dir + "/sub/c"); err != nil {
		t.Error("deleting a link took what it leads to")
	}

	// The key is of no use to somebody else, nor to a website on the portal.
	if status, _, _ := ask("GET", bert, do, dir, nil); status != 410 {
		t.Error("somebody else:", status)
	}
	if status, _, _ := ask("GET", anna, do, dir, nil, "Sec-Fetch-Site", "same-site"); status != 403 {
		t.Error("another site:", status)
	}

	for range 100 {
		if s := w.b.Status(); len(s.Sessions) == 1 && s.Sessions[0].Kind == "files" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if s := w.b.Status(); len(s.Sessions) != 1 {
		t.Errorf("status: %+v", s)
	}
	if err := w.people.End(t.Context(), "anna"); err != nil {
		t.Fatal(err)
	}
	if why := w.ends(c); why != "You are signed out" {
		t.Errorf("the end: %q", why)
	}
	if status, _, _ := ask("GET", anna, do, dir, nil); status != 410 {
		t.Error("after the end:", status)
	}
}
