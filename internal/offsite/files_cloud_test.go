package offsite

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// tree plays the files of Google, Microsoft and Dropbox with folders. Google names
// everything by a number, which is its path here.
type tree struct {
	t     *testing.T
	self  string
	mu    sync.Mutex
	files map[string][]byte // without an end for a folder
	dirs  map[string]bool
}

func (x *tree) add(name string, b []byte) {
	x.files[name] = b
	for d := path.Dir(name); d != "."; d = path.Dir(d) {
		x.dirs[d] = true
	}
}

func (x *tree) in(folder string, each func(name string, b []byte, folder bool)) {
	for d := range x.dirs {
		if up := path.Dir(d); up == folder || up == "." && folder == "" {
			each(path.Base(d), nil, true)
		}
	}
	for f, b := range x.files {
		if up := path.Dir(f); up == folder || up == "." && folder == "" {
			each(path.Base(f), b, false)
		}
	}
}

func (x *tree) send(w http.ResponseWriter, r *http.Request, name string) {
	b, ok := x.files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, "", time.Time{}, strings.NewReader(string(b)))
}

var (
	parentOf = regexp.MustCompile(`'([^']*)' in parents`)
	nameOf   = regexp.MustCompile(` name = '([^']*)'`)
)

func (x *tree) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	x.mu.Lock()
	defer x.mu.Unlock()
	type m = map[string]any
	say := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	p := r.URL.Path
	if strings.HasSuffix(p, "token") {
		say(200, m{"access_token": "access", "refresh_token": "first"})
		return
	}
	if r.Header.Get("Authorization") == "" && !strings.HasPrefix(p, "/direct/") {
		w.WriteHeader(401)
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	const google, one = "/drive/v3/files", "/me/drive/special/approot:/home"
	switch {
	case p == google && r.Method == http.MethodGet:
		q := r.FormValue("q")
		parent, name := parentOf.FindStringSubmatch(q), nameOf.FindStringSubmatch(q)
		up := ""
		if parent != nil {
			up = strings.TrimPrefix(parent[1], "id:")
		}
		out := []m{}
		x.in(up, func(n string, b []byte, folder bool) {
			if name != nil && name[1] != n || strings.Contains(q, "mimeType") && !folder {
				return
			}
			f := m{"id": "id:" + path.Join(up, n), "name": n, "modifiedTime": now, "mimeType": "text/plain", "size": fmt.Sprint(len(b))}
			if folder {
				f["mimeType"] = driveFolder
				delete(f, "size")
			}
			out = append(out, f)
		})
		say(200, m{"files": out})
	case p == google || p == "/upload"+google:
		var f struct {
			Name    string
			Parents []string
		}
		var data []byte
		if p == google {
			_ = json.NewDecoder(r.Body).Decode(&f)
		} else {
			_, a, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			parts := multipart.NewReader(r.Body, a["boundary"])
			one, err := parts.NextPart()
			if err != nil {
				x.t.Error(err)
				return
			}
			_ = json.NewDecoder(one).Decode(&f)
			two, _ := parts.NextPart()
			data, _ = io.ReadAll(two)
		}
		name := path.Join(strings.TrimPrefix(strings.Join(f.Parents, ""), "id:"), f.Name)
		if x.dirs[name] || x.files[name] != nil {
			x.t.Errorf("Google gets a second %s", name)
		}
		if p == google {
			x.dirs[name] = true
		} else {
			x.add(name, data)
		}
		say(200, m{"id": "id:" + name})
	case strings.Contains(p, google+"/id:"):
		_, name, _ := strings.Cut(p, "/id:")
		switch r.Method {
		case http.MethodDelete:
			delete(x.files, name)
			w.WriteHeader(204)
		case http.MethodPatch:
			b, _ := io.ReadAll(r.Body)
			x.files[name] = b
			say(200, m{"id": "id:" + name})
		default:
			x.send(w, r, name)
		}

	case strings.HasPrefix(p, "/direct/"):
		x.send(w, r, strings.TrimPrefix(p, "/direct/"))
	case strings.HasPrefix(p, one):
		name := strings.Trim(strings.TrimPrefix(p, one), "/")
		switch {
		case strings.HasSuffix(p, ":/children"):
			name = strings.TrimSuffix(name, ":/children")
			out := []m{}
			x.in(name, func(n string, b []byte, folder bool) {
				f := m{"name": n, "size": len(b), "lastModifiedDateTime": now}
				if folder {
					f["folder"] = m{"childCount": 1}
				}
				out = append(out, f)
			})
			if len(out) == 0 {
				say(404, m{"error": m{"code": "itemNotFound", "message": "no folder"}})
				return
			}
			say(200, m{"value": out})
		case r.Method == http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			x.add(strings.TrimSuffix(name, ":/content"), b)
			say(201, m{})
		case x.files[name] == nil:
			say(404, m{"error": m{"code": "itemNotFound", "message": "no file"}})
		case r.Method == http.MethodDelete:
			delete(x.files, name)
			w.WriteHeader(204)
		default:
			say(200, m{"@microsoft.graph.downloadUrl": x.self + "/direct/" + name})
		}

	case strings.HasPrefix(p, "/2/files/"):
		var a struct{ Path string }
		if h := r.Header.Get("Dropbox-API-Arg"); h != "" {
			_ = json.Unmarshal([]byte(h), &a)
		} else {
			_ = json.NewDecoder(r.Body).Decode(&a)
		}
		name := strings.Trim(strings.TrimPrefix(a.Path, "/home"), "/")
		missing := func() { say(409, m{"error_summary": "path/not_found/..", "error": m{".tag": "path"}}) }
		switch path.Base(p) {
		case "upload":
			b, _ := io.ReadAll(r.Body)
			x.add(name, b)
			say(200, m{})
		case "download":
			if x.files[name] == nil {
				missing()
				return
			}
			x.send(w, r, name)
		case "delete_v2":
			if x.files[name] == nil {
				say(409, m{"error_summary": "path_lookup/not_found/..", "error": m{".tag": "path_lookup"}})
				return
			}
			delete(x.files, name)
			say(200, m{})
		case "list_folder":
			out := []m{}
			x.in(name, func(n string, b []byte, folder bool) {
				f := m{".tag": "file", "name": n, "size": len(b), "server_modified": now}
				if folder {
					f = m{".tag": "folder", "name": n}
				}
				out = append(out, f)
			})
			if len(out) == 0 {
				missing()
				return
			}
			say(200, m{"entries": out})
		}
	default:
		x.t.Errorf("asked for %s %s", r.Method, p)
	}
}

func TestFilesInClouds(t *testing.T) {
	for _, kind := range []api.BackupPlaceType{api.BackupPlaceTypeGoogleDrive, api.BackupPlaceTypeOnedrive, api.BackupPlaceTypeDropbox} {
		t.Run(string(kind), func(t *testing.T) {
			x := &tree{t: t, files: map[string][]byte{}, dirs: map[string]bool{}}
			s := httptest.NewServer(x)
			defer s.Close()
			x.self = s.URL
			for _, v := range []*string{&googleSignIn, &googleAPI, &microsoftSignIn, &graph, &dropboxAPI, &dropboxContent} {
				old := *v
				*v = s.URL
				t.Cleanup(func() { *v = old })
			}
			p := api.BackupPlace{Name: "c", Type: kind, ClientId: model.Ptr("app-id"), ClientSecret: model.Ptr("x"), Folder: model.Ptr("home")}
			p.Token = model.Ptr(model.SignInToken(p, "first"))
			m, _ := manager(t, p)
			f := m.Reach(p)
			defer f.Close()
			tryFiles(t, f)
		})
	}
}
