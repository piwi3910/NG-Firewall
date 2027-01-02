package offsite

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/webdav"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// tryFiles does with a place what a backup does.
func tryFiles(t *testing.T, f *Files) {
	t.Helper()
	ctx := t.Context()
	if l, err := f.List(ctx, "kopia/home"); err != nil || len(l) != 0 {
		t.Fatalf("a folder that is not there has %v: %v", l, err)
	}
	if _, err := f.Get(ctx, "kopia/home/nothing", 0, -1); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file that is not there gives %v", err)
	}
	big := make([]byte, 3<<20+17)
	_, _ = rand.Read(big)
	var wg sync.WaitGroup
	for _, n := range []string{"kopia/home/p1", "kopia/home/p2", "kopia/home/p3", "backups/b-1/velero.json"} {
		wg.Go(func() {
			if err := f.Put(ctx, n, big); err != nil {
				t.Errorf("%s: %v", n, err)
			}
		})
	}
	wg.Wait()
	if err := f.Put(ctx, "kopia/home/p1", big[:100]); err != nil {
		t.Fatalf("writing it again: %v", err)
	}
	if err := f.Put(ctx, "kopia/home/empty", nil); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ from, size int64 }{{0, -1}, {1 << 20, 4096}, {int64(len(big)) - 5, 5}, {7, -1}} {
		b, err := f.Get(ctx, "kopia/home/p2", x.from, x.size)
		end := int64(len(big))
		if x.size >= 0 {
			end = x.from + x.size
		}
		if err != nil || !bytes.Equal(b, big[x.from:end]) {
			t.Errorf("bytes %d, %d long: got %d, %v", x.from, x.size, len(b), err)
		}
	}
	if err := f.Remove(ctx, "kopia/home/p3"); err != nil {
		t.Error(err)
	}
	if err := f.Remove(ctx, "kopia/home/p3"); err != nil {
		t.Errorf("removing it again: %v", err)
	}
	// What we remember and what is there have to be the same.
	for range 2 {
		l, err := f.List(ctx, "kopia/home")
		if err != nil || len(l) != 3 || l[0].Name != "empty" || l[1].Size != 100 || l[2].Size != int64(len(big)) || l[2].Folder || time.Since(l[1].Time).Abs() > time.Minute {
			t.Errorf("%+v: %v", l, err)
		}
		if l, err := f.List(ctx, ""); err != nil || len(l) < 2 || !l[0].Folder {
			t.Errorf("at the top: %+v: %v", l, err)
		}
		f.mu.Lock()
		clear(f.folders)
		f.mu.Unlock()
	}
	for _, n := range []string{"kopia/home/p1", "kopia/home/p2", "kopia/home/empty", "backups/b-1/velero.json"} {
		if err := f.Remove(ctx, n); err != nil {
			t.Error(err)
		}
	}
}

func TestFiles(t *testing.T) {
	files := t.TempDir()
	address, renew := sshServer(t, "pw")
	dav := httptest.NewServer(&webdav.Handler{FileSystem: webdav.Dir(files), LockSystem: webdav.NewMemLS()})
	defer dav.Close()
	nas := api.BackupPlace{Name: "nas", Type: api.BackupPlaceTypeSftp, Server: &address, Folder: &files, Username: model.Ptr("fw"), Password: model.Ptr("pw")}
	for _, p := range []api.BackupPlace{nas, {Name: "cloud", Type: api.BackupPlaceTypeWebdav, Url: &dav.URL}} {
		t.Run(p.Name, func(t *testing.T) {
			m, _ := manager(t, p)
			f := m.Reach(p)
			defer f.Close()
			tryFiles(t, f)
			if len(f.idle) > atOnce {
				t.Errorf("%d connections", len(f.idle))
			}
			_ = os.RemoveAll(filepath.Join(files, "kopia"))
		})
	}
	m, _ := manager(t, nas)
	read := func() error { _, err := m.Reach(nas).List(t.Context(), ""); return err }
	if err := read(); err != nil {
		t.Fatal(err)
	}
	renew()
	if read() == nil {
		t.Error("another server at the address gets the password")
	}
	if m.Meet(nas, true) == "" || read() != nil {
		t.Error("the key is not forgotten")
	}
}

// Real servers and services, described as in the configuration:
//
//	PLACES='[{"name":"nas","type":"smb","server":"127.0.0.1","share":"b","username":"u","password":"p"}]'
func TestRealPlaces(t *testing.T) {
	var l []api.BackupPlace
	if s := os.Getenv("PLACES"); s == "" {
		t.Skip("no PLACES")
	} else if err := json.Unmarshal([]byte(s), &l); err != nil {
		t.Fatal(err)
	}
	for _, p := range l {
		t.Run(p.Name, func(t *testing.T) {
			m, _ := manager(t, p)
			f := m.Reach(p)
			defer f.Close()
			tryFiles(t, f)
		})
	}
}
