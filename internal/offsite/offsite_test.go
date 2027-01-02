package offsite

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/webdav"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

type fakeEngine struct {
	c model.Config
	v api.Version
}

func (f *fakeEngine) Running() (model.Config, api.Version) { return f.c, f.v }
func (f *fakeEngine) Backup(string) (string, error) {
	return fmt.Sprintf("version %d", f.v.Version), nil
}
func (f *fakeEngine) HiddenBackup(string) (string, error) { return "hidden", nil }

func manager(t *testing.T, p api.BackupPlace) (*Manager, *fakeEngine) {
	e := &fakeEngine{model.Config{Backups: &[]api.BackupPlace{p}}, api.Version{Version: 1, Time: time.Now()}}
	e.c.System.Hostname = "fw-home"
	m := New(filepath.Join(t.TempDir(), "backups.json"), e)
	m.publish = func(kind, _, _ string) { t.Log(kind) }
	return m, e
}

// sshServer offers the files of a folder to who has the password or a key.
func sshServer(t *testing.T, password string) (address string, renew func()) {
	signer := func() ssh.Signer {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		s, _ := ssh.NewSignerFromKey(k)
		return s
	}
	var mu sync.Mutex
	key := signer()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conf := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
				if string(p) != password {
					return nil, errors.New("no")
				}
				return nil, nil
			}}
			mu.Lock()
			conf.AddHostKey(key)
			mu.Unlock()
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for n := range chans {
					ch, r, _ := n.Accept()
					go func() {
						for x := range r {
							_ = x.Reply(x.Type == "subsystem", nil)
						}
					}()
					s, _ := sftp.NewServer(ch)
					go func() { _ = s.Serve(); ch.Close() }()
				}
			}()
		}
	}()
	return l.Addr().String(), func() { mu.Lock(); key = signer(); mu.Unlock() }
}

func names(t *testing.T, dir string) (out []string) {
	l, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range l {
		out = append(out, f.Name())
	}
	return out
}

func TestCopies(t *testing.T) {
	files := t.TempDir()
	if err := os.WriteFile(filepath.Join(files, "holiday.jpg"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	address, renew := sshServer(t, "pw")
	dav := httptest.NewServer(&webdav.Handler{FileSystem: webdav.Dir(files), LockSystem: webdav.NewMemLS()})
	defer dav.Close()
	bucket := httptest.NewServer(fakeS3(files))
	defer bucket.Close()
	fakeClouds(t, files)
	app := model.Ptr("app-id")
	for _, p := range []api.BackupPlace{
		{Name: "nas", Type: api.BackupPlaceTypeSftp, Server: &address, Folder: &files, Username: model.Ptr("fw"), Password: model.Ptr("pw")},
		{Name: "cloud", Type: api.BackupPlaceTypeWebdav, Url: &dav.URL, Username: model.Ptr("fw"), Password: model.Ptr("pw")},
		{Name: "s3", Type: api.BackupPlaceTypeS3, Url: &bucket.URL, Bucket: model.Ptr("b"), Folder: model.Ptr("home fw"), Username: model.Ptr("k"), Password: model.Ptr("s")},
		{Name: "google", Type: api.BackupPlaceTypeGoogleDrive, ClientId: app, ClientSecret: model.Ptr("x"), Folder: model.Ptr("home's/fw")},
		{Name: "microsoft", Type: api.BackupPlaceTypeOnedrive, ClientId: app, ClientSecret: model.Ptr("x"), Folder: model.Ptr("hömé fw")},
		{Name: "dropbox", Type: api.BackupPlaceTypeDropbox, ClientId: app, ClientSecret: model.Ptr("x"), Folder: model.Ptr("hömé fw")},
	} {
		p.Keep = model.Ptr(2)
		if p.ClientId != nil {
			p.Token = model.Ptr(model.SignInToken(p, "first"))
		}
		m, e := manager(t, p)
		for v := 1; v <= 4; v++ {
			e.v = api.Version{Version: v, Time: time.Now()}
			m.look(t.Context(), time.Now())
		}
		s, err := m.Status()
		if err != nil {
			t.Fatal(err)
		}
		if x := s.Places[0]; !x.Current || model.Int(x.Version) != 4 || model.Int(x.Copies) != 2 {
			t.Errorf("%s: %s", p.Name, model.Str(x.Error))
		}
		l := names(t, files)
		if len(l) != 3 || !slices.Contains(l, "holiday.jpg") || !slices.ContainsFunc(l, func(n string) bool { return strings.Contains(n, "-v000003-") }) {
			t.Errorf("%s left %v", p.Name, l)
		}
		b, _ := os.ReadFile(filepath.Join(files, *s.Places[0].File))
		if string(b) != "version 4" {
			t.Errorf("%s wrote %q", p.Name, b)
		}
		// Somebody deletes the copy. The daily look makes another.
		_ = os.Remove(filepath.Join(files, *s.Places[0].File))
		m.look(t.Context(), time.Now().Add(time.Hour))
		if len(names(t, files)) != 2 {
			t.Errorf("%s looked too early", p.Name)
		}
		m.look(t.Context(), time.Now().Add(25*time.Hour))
		if len(names(t, files)) != 3 {
			t.Errorf("%s: a lost copy did not come back", p.Name)
		}
		// A draft writes the same copy again, and keeps what is there.
		draft := p
		draft.Encrypt = model.Ptr(api.BackupPlaceEncryptEverything)
		if _, err := m.Copy(t.Context(), draft); err != nil || len(names(t, files)) != 3 {
			t.Errorf("%s: a draft left %v: %v", p.Name, names(t, files), err)
		}
		// Before the next place starts.
		for _, n := range names(t, files) {
			if strings.HasSuffix(n, ".conf") {
				_ = os.Remove(filepath.Join(files, n))
			}
		}
	}

	// Another server at the same address does not get the password.
	p := api.BackupPlace{Name: "nas", Type: api.BackupPlaceTypeSftp, Server: &address, Folder: &files, Username: model.Ptr("fw"), Password: model.Ptr("pw")}
	m, _ := manager(t, p)
	if _, err := m.Copy(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	renew()
	if _, err := m.Copy(t.Context(), p); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Errorf("%v", err)
	}
	if !m.ForgetKey("nas") || m.ForgetKey("other") {
		t.Error("the key is not forgotten")
	}
	if _, err := m.Copy(t.Context(), p); err != nil {
		t.Error(err)
	}
	p.Password = model.Ptr("wrong")
	if _, err := m.Copy(t.Context(), p); err == nil || !strings.Contains(err.Error(), "does not accept the user name") {
		t.Errorf("%v", err)
	}
	// Its own key is there from the start, and stays.
	s1, _ := m.Status()
	s2, _ := New(m.path, m.engine).Status()
	if !strings.HasPrefix(s1.PublicKey, "ssh-ed25519 ") || s1.PublicKey != s2.PublicKey {
		t.Errorf("%s, then %s", s1.PublicKey, s2.PublicKey)
	}
}

func TestFailuresAreReported(t *testing.T) {
	p := api.BackupPlace{Name: "nas", Type: api.BackupPlaceTypeWebdav, Url: model.Ptr("http://127.0.0.1:1/")}
	m, _ := manager(t, p)
	var got []string
	m.publish = func(kind, _, _ string) { got = append(got, kind) }
	now := time.Now()
	for range 5 {
		m.look(t.Context(), now)
		now = now.Add(2 * time.Hour)
	}
	if strings.Join(got, ",") != "backup-failed" {
		t.Errorf("%v", got)
	}
	m.Leads = func() bool { return false }
	m.state.Records = map[string]*record{}
	m.look(t.Context(), now)
	if len(m.state.Records) != 0 {
		t.Error("the second member of a cluster also stores copies")
	}
}

// fakeS3 keeps the objects of the folder "home fw" in dir, two on a page.
func fakeS3(dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=k/") {
			w.WriteHeader(403)
			return
		}
		file := filepath.Join(dir, filepath.Base(r.URL.Path))
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/b/home fw/"):
			b, _ := io.ReadAll(r.Body)
			_ = os.WriteFile(file, b, 0o600)
		case r.Method == http.MethodDelete:
			_ = os.Remove(file)
		default:
			l, _ := os.ReadDir(dir)
			from := 0
			_, _ = fmt.Sscan(r.URL.Query().Get("continuation-token"), &from)
			fmt.Fprint(w, "<ListBucketResult>")
			for i := from; i < min(from+2, len(l)); i++ {
				fmt.Fprintf(w, "<Contents><Key>home fw/%s</Key></Contents>", l[i].Name())
			}
			if from+2 < len(l) {
				fmt.Fprintf(w, "<NextContinuationToken>%d</NextContinuationToken>", from+2)
			}
			fmt.Fprint(w, "</ListBucketResult>")
		}
	})
}

// The example in the documentation of Amazon.
func TestSignature(t *testing.T) {
	got := ""
	u, _ := url.Parse("http://examplebucket.s3.amazonaws.com/")
	s := &s3{c: &http.Client{Transport: roundTrip(func(r *http.Request) { got = r.Header.Get("Authorization") })}, base: u, region: "us-east-1",
		key: "AKIAIOSFODNN7EXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", now: func() time.Time { return time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC) }}
	_, _ = s.request(context.Background(), "GET", "", [][2]string{{"max-keys", "2"}, {"prefix", "J"}}, nil)
	if !strings.HasSuffix(got, "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7") {
		t.Error(got)
	}
}

type roundTrip func(*http.Request)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	f(r)
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}
