package catalog

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func signed(key ed25519.PrivateKey, text string) []byte {
	b, _ := json.Marshal(map[string]string{"signature": base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(signedAs+text))), "catalogue": text})
	return b
}

// tree is the shipped catalogue, to change something in it.
func tree(t *testing.T) map[string]any {
	t.Helper()
	var file struct{ Catalogue string }
	out := map[string]any{}
	if err := json.Unmarshal(shipped, &file); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(file.Catalogue), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func appOf(c map[string]any, name string) map[string]any {
	for _, a := range c["apps"].([]any) {
		if a := a.(map[string]any); a["name"] == name {
			return a
		}
	}
	return nil
}

func text(c map[string]any) string {
	b, _ := json.Marshal(c)
	return string(b)
}

// keep puts the catalogue back that other tests use.
func keep(t *testing.T) {
	now := current.Load()
	t.Cleanup(func() { current.Store(now) })
}

func TestShippedCatalogueIsWhole(t *testing.T) {
	if b := current.Load(); len(b.left) > 0 || len(b.apps) < 15 || b.built.IsZero() {
		t.Errorf("%v %v %d", b.left, b.built, len(b.apps))
	}
}

func TestRefresh(t *testing.T) {
	keep(t)
	public, key, _ := ed25519.GenerateKey(nil)
	var answer []byte
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(answer) }))
	defer web.Close()
	open := func(file string) *Source {
		s := Open(file)
		s.address, s.key = web.URL, public
		return s
	}
	file := filepath.Join(t.TempDir(), "catalogue.json")
	s := open(file)

	c := tree(t)
	c["built"] = current.Load().built.Add(time.Hour)
	ntfy := appOf(c, "ntfy")
	ntfy["title"] = "Another title"
	ntfy["somethingNew"] = true // about an app, which does no harm
	answer = signed(key, text(c))
	if err := s.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if a, _ := Find("ntfy"); a.Title != "Another title" {
		t.Errorf("the catalogue is not in use: %+v", a)
	}
	if x := s.Status(); x.Error != nil || x.Checked == nil || len(x.LeftOut) != 0 {
		t.Errorf("%+v", x)
	}
	newest := current.Load()

	_, stranger, _ := ed25519.GenerateKey(nil)
	c["built"] = newest.built.Add(time.Hour)
	later := text(c)
	c["format"] = 2
	future := text(c)
	c["format"], c["built"] = 1, newest.built.Add(-time.Minute)
	for want, b := range map[string][]byte{
		"not from its makers": signed(stranger, later),
		"not a catalogue":     []byte("<html>"),
		"newer version of":    signed(key, future),
		"older than the one":  signed(key, text(c)),
		"no app for this":     signed(key, `{"format":1,"built":"2099-01-01T00:00:00Z","apps":[]}`),
		"is not from its":     []byte(strings.Replace(string(signed(key, later)), "Another title", "An evil title", 1)),
	} {
		answer = b
		if err := s.Refresh(t.Context()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
		if current.Load() != newest || s.Status().Error == nil {
			t.Errorf("%s: it is in use", want)
		}
	}
}

func TestStoredCatalogue(t *testing.T) {
	keep(t)
	before := current.Load()
	// Nobody can put one there that is not signed, and a damaged one does no harm.
	_, stranger, _ := ed25519.GenerateKey(nil)
	c := tree(t)
	c["built"] = before.built.Add(time.Hour)
	for _, b := range [][]byte{signed(stranger, text(c)), []byte("{"), shipped} {
		file := filepath.Join(t.TempDir(), "catalogue.json")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		Open(file)
		if current.Load() != before {
			t.Error("it is in use")
		}
	}
}

// What is signed can still ask for too much, or be for a later version.
func TestAppsThatAskForTooMuch(t *testing.T) {
	public, key, _ := ed25519.GenerateKey(nil)
	part := func(a map[string]any) map[string]any {
		return a["container"].(map[string]any)["parts"].([]any)[0].(map[string]any)
	}
	container := func(a map[string]any) map[string]any { return a["container"].(map[string]any) }
	version := func(a map[string]any) map[string]any { return a["versions"].([]any)[0].(map[string]any) }
	for what, change := range map[string]func(map[string]any){
		"host network":   func(a map[string]any) { container(a)["hostNetwork"] = true },
		"special rights": func(a map[string]any) { part(a)["privileged"] = true },
		"devices":        func(a map[string]any) { part(a)["devices"] = []string{"/dev/sda"} },
		"folder above":   func(a map[string]any) { part(a)["volumes"] = []string{"/data/../../etc"} },
		"no digest": func(a map[string]any) {
			version(a)["images"] = map[string]any{"main": "docker.io/binwiederhier/ntfy:v2"}
		},
		"other registry": func(a map[string]any) {
			version(a)["images"] = map[string]any{"main": "evil.example/a/b:1@sha256:" + strings.Repeat("a", 64)}
		},
		"no image":        func(a map[string]any) { version(a)["images"] = map[string]any{} },
		"no memory limit": func(a map[string]any) { delete(part(a), "memoryMb") },
		"script as link":  func(a map[string]any) { a["website"] = "javascript:alert(1)" },
		"script in notes": func(a map[string]any) { version(a)["notes"] = "javascript:alert(1)" },
		"logo elsewhere":  func(a map[string]any) { a["logo"] = "https://example.com/logo.png" },
		"logo as page":    func(a map[string]any) { a["logo"] = "data:text/html;base64,AAAA" },
		"web elsewhere":   func(a map[string]any) { container(a)["web"] = "https://evil.example/{address}" },
		"wrong port":      func(a map[string]any) { container(a)["ports"] = []string{"all/1"} },
		"wrong setting":   func(a map[string]any) { part(a)["environment"] = map[string]any{"A B": "x"} },
		"wrong name":      func(a map[string]any) { a["name"] = "../x" },
		"twice":           func(a map[string]any) { a["name"] = "grafana" },
		"both kinds":      func(a map[string]any) { a["machine"] = map[string]any{} },
		"no versions":     func(a map[string]any) { a["versions"] = []any{} },
		"long text":       func(a map[string]any) { a["about"] = strings.Repeat("a", 5000) },
	} {
		c := tree(t)
		change(appOf(c, "ntfy"))
		b, err := readBook(signed(key, text(c)), public)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.left) != 1 || len(b.apps) != len(All())-1 {
			t.Errorf("%s: %v was left out", what, b.left)
		}
	}
	for what, change := range map[string]func(map[string]any){
		"cards": func(a map[string]any) { a["machine"].(map[string]any)["devices"] = []string{"0000:01:00.0"} },
		"plain http": func(a map[string]any) {
			version(a)["disks"] = map[string]any{"amd64": map[string]any{"url": "http://example.com/a"}}
		},
		"own file": func(a map[string]any) {
			version(a)["disks"] = map[string]any{"amd64": map[string]any{"url": "file:///etc/shadow"}}
		},
	} {
		c := tree(t)
		change(appOf(c, "debian"))
		if b, err := readBook(signed(key, text(c)), public); err != nil || len(b.left) != 1 {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestInstallChosenVersion(t *testing.T) {
	a, _ := Find("ntfy")
	old := strings.Repeat("b", 64)
	a.Versions = append(a.Versions, Version{Version: "2.0.0", Images: map[string]string{"main": "docker.io/binwiederhier/ntfy:v2.0.0@sha256:" + old}})
	c := engine.FirstConfig([]string{"eth0", "eth1"})
	if _, err := Install(&c, a, api.InstallRequest{Version: model.Ptr("1.0")}, around()); err == nil || !strings.Contains(err.Error(), "no version 1.0") {
		t.Error(err)
	}
	if _, err := Install(&c, a, api.InstallRequest{Version: model.Ptr("2.0.0")}, around()); err != nil {
		t.Fatal(err)
	}
	if i := model.Containers(c)[0].Image; !strings.HasSuffix(i, old) {
		t.Error(i)
	}
	// The newest stays what others get.
	if b, _ := Find("ntfy"); strings.HasSuffix(b.Parts[0].Image, old) {
		t.Error("the catalogue changed")
	}
	u, _ := Find("ubuntu")
	if _, err := Install(&c, u, api.InstallRequest{Version: model.Ptr("24.04 LTS"), Settings: &[]api.ContainerSetting{{Name: "PASSWORD", Value: "only for this test"}}}, around()); err != nil {
		t.Fatal(err)
	}
	if i := *model.Machines(c)[0].Image; !strings.Contains(i, "24.04") {
		t.Error(i)
	}
}
