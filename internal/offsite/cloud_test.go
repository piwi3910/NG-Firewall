package offsite

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// fakeClouds plays Google, Microsoft and Dropbox, as their documentation describes
// them. They keep their files in dir. Each refresh token works once.
func fakeClouds(t *testing.T, dir string) (pending *int) {
	pending = new(int)
	valid, n := map[string]string{}, 0 // by address
	folders := map[string]string{}     // of Google: name and parent, to number
	challenge := ""
	say := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	type m = map[string]any
	var s *httptest.Server
	list := func() (out []string) { return names(t, dir) }
	write := func(name string, r io.Reader) {
		b, _ := io.ReadAll(r)
		_ = os.WriteFile(filepath.Join(dir, filepath.Base(name)), b, 0o600)
	}
	mux := http.NewServeMux()
	device := func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "app-id" || r.FormValue("scope") == "" {
			say(w, 401, m{"error": "invalid_client", "error_description": "no such app\nTrace: 1"})
			return
		}
		say(w, 200, m{"device_code": "dev", "user_code": "ABCD-EFGH", "verification_url": "https://example.com/device", "expires_in": 900, "interval": 1})
	}
	mux.HandleFunc("POST /device/code", device)
	mux.HandleFunc("POST /common/oauth2/v2.0/devicecode", device)
	token := func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		bad := false
		if r.Form.Has("client_secret") != (r.URL.Path == "/token") {
			t.Errorf("the client secret at %s", r.URL.Path)
		}
		switch r.PostForm.Get("grant_type") {
		case "refresh_token":
			want := valid[r.URL.Path]
			if want == "" {
				want = "first"
			}
			bad = r.FormValue("refresh_token") != want
		case "authorization_code":
			h := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			bad = r.FormValue("code") != "from-page" || base64.RawURLEncoding.EncodeToString(h[:]) != challenge
		default:
			if *pending > 0 {
				*pending--
				say(w, 428, m{"error": "authorization_pending"})
				return
			}
			bad = r.FormValue("device_code") != "dev"
		}
		if bad {
			say(w, 400, m{"error": "invalid_grant", "error_description": "no"})
			return
		}
		n++
		valid[r.URL.Path] = fmt.Sprint("token", n)
		say(w, 200, m{"access_token": "access", "refresh_token": valid[r.URL.Path]})
	}
	mux.HandleFunc("POST /token", token)
	mux.HandleFunc("POST /common/oauth2/v2.0/token", token)
	mux.HandleFunc("POST /oauth2/token", token)
	mux.HandleFunc("GET /challenge", func(_ http.ResponseWriter, r *http.Request) { challenge = r.FormValue("code_challenge") })

	mux.HandleFunc("GET /drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("q")
		var out []m
		if strings.Contains(q, "mimeType") {
			for k, id := range folders {
				name, parent, _ := strings.Cut(k, "|")
				if strings.Contains(q, "name = '"+strings.ReplaceAll(name, "'", `\'`)+"'") && (parent == "" || strings.Contains(q, "'"+parent+"' in parents")) {
					out = append(out, m{"id": id, "name": name})
				}
			}
			say(w, 200, m{"files": out})
			return
		}
		if !strings.Contains(q, "'f2' in parents") {
			t.Errorf("Google is asked for %s", q)
		}
		l, from := list(), 0
		_, _ = fmt.Sscan(r.FormValue("pageToken"), &from)
		for i := from; i < min(from+2, len(l)); i++ {
			out = append(out, m{"id": "id-" + l[i], "name": l[i]})
		}
		page := m{"files": out}
		if from+2 < len(l) {
			page["nextPageToken"] = fmt.Sprint(from + 2)
		}
		say(w, 200, page)
	})
	mux.HandleFunc("POST /drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		var f struct {
			Name    string
			Parents []string
		}
		_ = json.NewDecoder(r.Body).Decode(&f)
		id := fmt.Sprint("f", len(folders)+1)
		folders[f.Name+"|"+strings.Join(f.Parents, "")] = id
		say(w, 200, m{"id": id})
	})
	mux.HandleFunc("POST /upload/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		_, p, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		parts := multipart.NewReader(r.Body, p["boundary"])
		var f struct{ Name string }
		one, err := parts.NextPart()
		if err != nil {
			t.Error(err)
			return
		}
		_ = json.NewDecoder(one).Decode(&f)
		two, _ := parts.NextPart()
		if slices.Contains(list(), f.Name) {
			t.Errorf("Google gets a second %s", f.Name)
		}
		write(f.Name, two)
		say(w, 200, m{"id": "id-" + f.Name})
	})
	mux.HandleFunc("PATCH /upload/drive/v3/files/{id}", func(w http.ResponseWriter, r *http.Request) {
		write(strings.TrimPrefix(r.PathValue("id"), "id-"), r.Body)
		say(w, 200, m{"id": r.PathValue("id")})
	})
	mux.HandleFunc("DELETE /drive/v3/files/{id}", func(w http.ResponseWriter, r *http.Request) {
		_ = os.Remove(filepath.Join(dir, strings.TrimPrefix(r.PathValue("id"), "id-")))
		w.WriteHeader(204)
	})

	const root = "/me/drive/special/approot:/hömé fw"
	mux.HandleFunc("/me/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, root+"/") && strings.HasSuffix(r.URL.Path, ":/content"):
			write(strings.TrimSuffix(r.URL.Path, ":/content"), r.Body)
			say(w, 201, m{})
		case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, root+"/"):
			_ = os.Remove(filepath.Join(dir, filepath.Base(r.URL.Path)))
			w.WriteHeader(204)
		case r.URL.Path == root+":/children" && len(list()) == 1:
			say(w, 404, m{"error": m{"code": "itemNotFound", "message": "no folder"}})
		case r.URL.Path == root+":/children":
			l, from := list(), 0
			_, _ = fmt.Sscan(r.FormValue("from"), &from)
			page := m{"value": []m{{"name": l[from]}}}
			if from+1 < len(l) {
				page["@odata.nextLink"] = fmt.Sprintf("%s/me/drive/special/approot:/h%%C3%%B6m%%C3%%A9%%20fw:/children?from=%d", s.URL, from+1)
			}
			say(w, 200, page)
		default:
			t.Errorf("Microsoft is asked for %s %s", r.Method, r.URL.Path)
		}
	})

	mux.HandleFunc("POST /2/files/{what...}", func(w http.ResponseWriter, r *http.Request) {
		var a struct{ Path, Cursor string }
		if h := r.Header.Get("Dropbox-API-Arg"); h != "" {
			_ = json.Unmarshal([]byte(h), &a)
		} else {
			_ = json.NewDecoder(r.Body).Decode(&a)
		}
		if a.Cursor == "" && !strings.HasPrefix(a.Path, "/hömé fw") {
			t.Errorf("Dropbox is asked for %q", a.Path)
		}
		switch l := list(); r.PathValue("what") {
		case "upload":
			write(a.Path, r.Body)
			say(w, 200, m{})
		case "delete_v2":
			_ = os.Remove(filepath.Join(dir, filepath.Base(a.Path)))
			say(w, 200, m{})
		case "list_folder":
			if len(l) == 1 {
				say(w, 409, m{"error_summary": "path/not_found/..", "error": m{".tag": "path"}})
				return
			}
			say(w, 200, m{"entries": []m{{"name": l[0]}}, "cursor": "c", "has_more": true})
		case "list_folder/continue":
			var e []m
			for _, n := range l[1:] {
				e = append(e, m{"name": n})
			}
			say(w, 200, m{"entries": e, "has_more": false})
		}
	})
	s = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api := strings.HasPrefix(r.URL.Path, "/drive") || strings.HasPrefix(r.URL.Path, "/upload") || strings.HasPrefix(r.URL.Path, "/me/") || strings.HasPrefix(r.URL.Path, "/2/")
		if api && r.Header.Get("Authorization") != "Bearer access" {
			w.WriteHeader(401)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(s.Close)
	for _, v := range []*string{&googleSignIn, &googleAPI, &microsoftSignIn, &graph, &dropboxAPI, &dropboxContent} {
		old := *v
		*v = s.URL
		t.Cleanup(func() { *v = old })
	}
	old := dropboxPage
	dropboxPage = s.URL + "/challenge"
	t.Cleanup(func() { dropboxPage = old })
	return pending
}

func TestSignIn(t *testing.T) {
	files := t.TempDir()
	_ = os.WriteFile(filepath.Join(files, "a"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(files, "b"), nil, 0o600)
	pending := fakeClouds(t, files)
	for _, kind := range []api.BackupPlaceType{api.BackupPlaceTypeGoogleDrive, api.BackupPlaceTypeOnedrive} {
		p := api.BackupPlace{Name: "c", Type: kind, ClientId: model.Ptr("app-id"), ClientSecret: model.Ptr("x"), Folder: model.Ptr("x/y")}
		m, _ := manager(t, p)
		if _, err := m.FinishSignIn(t.Context(), p, "", ""); err == nil {
			t.Error("a sign-in ended that never began")
		}
		*pending = 1
		b, err := m.StartSignIn(t.Context(), p)
		if err != nil || model.Str(b.Code) != "ABCD-EFGH" || b.Address != "https://example.com/device" || time.Until(b.Expires) < time.Minute {
			t.Fatalf("%s: %+v %v", kind, b, err)
		}
		// The second question comes too early to be passed on.
		for range 2 {
			if got, err := m.FinishSignIn(t.Context(), p, b.Id, ""); got != "" || err != nil {
				t.Errorf("%s: %q %v", kind, got, err)
			}
		}
		m.signIns[b.Id].next = time.Time{}
		other := p
		other.ClientId = model.Ptr("other")
		// Somebody else signs in for the same place at the same time.
		if _, err := m.StartSignIn(t.Context(), p); err != nil {
			t.Error(err)
		}
		got, err := m.FinishSignIn(t.Context(), p, b.Id, "")
		if err != nil || got == "" {
			t.Fatalf("%s: %v", kind, err)
		}
		p.Token, other.Token = &got, &got
		if model.SignInOf(p) == "" || model.SignInOf(other) != "" {
			t.Error("a sign-in is good for another app")
		}
		if _, err := m.StartSignIn(t.Context(), other); err == nil || !strings.Contains(err.Error(), "no such app") || strings.Contains(err.Error(), "Trace") {
			t.Errorf("%s: %v", kind, err)
		}
	}

	p := api.BackupPlace{Name: "d", Type: api.BackupPlaceTypeDropbox, ClientId: model.Ptr("app-id"), Folder: model.Ptr("hömé fw")}
	m, _ := manager(t, p)
	b, err := m.StartSignIn(t.Context(), p)
	if err != nil || !model.Bool(b.ReturnsCode) {
		t.Fatal(err)
	}
	u, err := url.Parse(b.Address)
	if err != nil || u.Query().Get("token_access_type") != "offline" {
		t.Error(b.Address)
	}
	r, err := http.Get(b.Address)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if _, err := m.FinishSignIn(t.Context(), p, b.Id, "wrong"); err == nil || !strings.Contains(err.Error(), "the code is not valid") {
		t.Errorf("%v", err)
	}
	got, err := m.FinishSignIn(t.Context(), p, b.Id, " from-page\n")
	if err != nil {
		t.Fatal(err)
	}
	// A draft can be tried, a token that was used elsewhere not.
	p.Token = &got
	for range 2 { // the second one with a new token, which a draft must not lose
		if _, err := m.Copy(t.Context(), p); err != nil {
			t.Error(err)
		}
		m = New(m.path, m.engine)
	}
	p.Token = model.Ptr(model.SignInToken(p, "old"))
	if _, err := m.Copy(t.Context(), p); err == nil || !strings.Contains(err.Error(), "Sign in again") {
		t.Errorf("%v", err)
	}
}

func TestASCII(t *testing.T) {
	in := "ö/😀\x7f\""
	s, err := ascii(in)
	var back string
	if err != nil || json.Unmarshal([]byte(s), &back) != nil || back != in || strings.ContainsFunc(s, func(r rune) bool { return r > 0x7e }) {
		t.Errorf("%q", s)
	}
}

// A firewall from before the product had its name goes on with its folder.
func TestGoogleFolderOfBefore(t *testing.T) {
	fakeClouds(t, t.TempDir())
	enter := func(name string) string {
		g := &googleDrive{cloud: &cloud{http.DefaultClient, "access"}, ids: map[string][]string{}}
		if err := g.enter(t.Context(), name); err != nil {
			t.Fatal(err)
		}
		return g.folder
	}
	old := enter(oldGoogleFolder)
	if got := enter(googleFolder); got != old {
		t.Errorf("the copies go to folder %s instead of %s", got, old)
	}
	if got := enter("another"); got == old {
		t.Error("a folder that somebody chose is not the one of before")
	}
}
