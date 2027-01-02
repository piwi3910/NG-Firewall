package s3serve

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/offsite"
)

type memory struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (m *memory) Put(_ context.Context, name string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[name] = b
	return nil
}

func (m *memory) Get(_ context.Context, name string, from, size int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.files[name][from : from+size], nil
}

func (m *memory) Stat(_ context.Context, name string) (offsite.Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[name]
	if !ok {
		return offsite.Entry{}, fs.ErrNotExist
	}
	return offsite.Entry{Name: name, Size: int64(len(b)), Time: time.Unix(1e9, 0)}, nil
}

func (m *memory) Remove(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.files, name)
	return nil
}

func (m *memory) List(_ context.Context, folder string) ([]offsite.Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if folder != "" {
		folder += "/"
	}
	var out []offsite.Entry
	for n, b := range m.files {
		rest, ok := strings.CutPrefix(n, folder)
		if !ok {
			continue
		}
		first, _, more := strings.Cut(rest, "/")
		e := offsite.Entry{Name: first, Folder: more}
		if !more {
			e.Size = int64(len(b))
		}
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out, nil
}

func serve(t *testing.T) (*memory, string, func(method, path, body string, header ...string) (int, string, http.Header)) {
	m := &memory{files: map[string][]byte{}}
	s := httptest.NewServer(&Server{Key: "k", Bucket: func(n string) Files {
		if n != "b" {
			return nil
		}
		return m
	}})
	t.Cleanup(s.Close)
	return m, s.URL, func(method, path, body string, header ...string) (int, string, http.Header) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, s.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=k/20270101/x/s3/aws4_request, Signature=0")
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		a, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Body.Close()
		b, _ := io.ReadAll(a.Body)
		return a.StatusCode, string(b), a.Header
	}
}

func TestRefuses(t *testing.T) {
	m, _, do := serve(t)
	m.files["a"] = []byte("x")
	for _, x := range []struct {
		method, path, key string
		want              int
	}{
		{"GET", "/b/a", "", 200}, {"GET", "/b/a", "other", 403}, {"GET", "/b/a", "k2", 403}, {"GET", "/other/a", "", 404}, {"GET", "/b/nothing", "", 404}, {"HEAD", "/b/nothing", "", 404},
		{"PUT", "/b/%2e%2e/a", "", 400}, {"PUT", "/b/x/..%2f..%2fa", "", 400}, {"PUT", "/b/x//a", "", 400}, {"PUT", `/b/x%5c..%5ca`, "", 400},
		{"GET", "/b/a?acl", "", 501}, {"PUT", "/b/a?tagging", "", 501},
	} {
		h := []string{}
		if x.key != "" {
			h = []string{"Authorization", "AWS4-HMAC-SHA256 Credential=" + x.key + "/20270101"}
		}
		if got, b, _ := do(x.method, x.path, "", h...); got != x.want {
			t.Errorf("%s %s with key %q: %d %s", x.method, x.path, x.key, got, b)
		}
	}
	if got, _, _ := do("GET", "/b/a", "", "Authorization", ""); got != 403 {
		t.Errorf("without a key: %d", got)
	}
	if len(m.files) != 1 {
		t.Errorf("%v", m.files)
	}
}

func TestRanges(t *testing.T) {
	m, _, do := serve(t)
	m.files["a/b"] = []byte("0123456789")
	for h, want := range map[string]string{"": "0123456789", "bytes=2-4": "234", "bytes=7-": "789", "bytes=-3": "789", "bytes=8-100": "89"} {
		status, b, head := do("GET", "/b/a/b", "", "Range", h)
		if b != want || h != "" && (status != 206 || !strings.HasSuffix(head.Get("Content-Range"), "/10")) {
			t.Errorf("%s: %d %q %q", h, status, b, head.Get("Content-Range"))
		}
	}
	for _, h := range []string{"bytes=10-", "bytes=5-2", "bytes=x"} {
		if status, _, _ := do("GET", "/b/a/b", "", "Range", h); status != 416 {
			t.Errorf("%s: %d", h, status)
		}
	}
	if _, _, head := do("HEAD", "/b/a/b", ""); head.Get("Content-Length") != "10" {
		t.Error(head)
	}
}

func TestStreamedBodies(t *testing.T) {
	m, _, do := serve(t)
	chunks := "4;chunk-signature=00\r\nabcd\r\n3;chunk-signature=00\r\nefg\r\n0;chunk-signature=00\r\nx-amz-checksum-crc32:AAAA\r\n\r\n"
	kind := []string{"X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER", "X-Amz-Decoded-Content-Length", "7"}
	if status, b, _ := do("PUT", "/b/a", chunks, kind...); status != 200 || string(m.files["a"]) != "abcdefg" {
		t.Errorf("%d %s %q", status, b, m.files["a"])
	}
	for _, bad := range []string{chunks[:30], strings.Replace(chunks, "abcd", "ab", 1), strings.Replace(chunks, "3;", "-3;", 1), ""} {
		if status, _, _ := do("PUT", "/b/bad", bad, kind...); status != 400 || m.files["bad"] != nil {
			t.Errorf("%q: %d", bad, status)
		}
	}
}

func TestParts(t *testing.T) {
	m, _, do := serve(t)
	_, b, _ := do("POST", "/b/big?uploads", "")
	id := regexp.MustCompile("<UploadId>(.*)</UploadId>").FindStringSubmatch(b)
	if id == nil {
		t.Fatal(b)
	}
	do("PUT", "/b/big?partNumber=2&uploadId="+id[1], "two")
	do("PUT", "/b/big?partNumber=1&uploadId="+id[1], "one")
	if status, b, _ := do("POST", "/b/big?uploadId="+id[1], ""); status != 200 || string(m.files["big"]) != "onetwo" {
		t.Errorf("%d %s %q", status, b, m.files["big"])
	}
	if status, _, _ := do("PUT", "/b/big?partNumber=1&uploadId="+id[1], "x"); status != 404 {
		t.Errorf("an upload that is over takes more: %d", status)
	}
}

func TestLists(t *testing.T) {
	m, _, do := serve(t)
	for _, n := range []string{"kopia/a/1", "kopia/a/2", "kopia/b", "kopia-x", "restic/é f"} {
		m.files[n] = nil
	}
	key := regexp.MustCompile("<(?:Key|Prefix)>([^<]+)</")
	get := func(q string) (out []string) {
		_, b, _ := do("GET", "/b?list-type=2"+q, "")
		for _, k := range key.FindAllStringSubmatch(b, -1) {
			out = append(out, k[1])
		}
		return out
	}
	for q, want := range map[string]string{
		"":                                    "kopia-x kopia/a/1 kopia/a/2 kopia/b restic/é f",
		"&delimiter=/":                        "kopia-x kopia/ restic/",
		"&delimiter=/&prefix=kopia/":          "kopia/ kopia/b kopia/a/", // the first is the question
		"&prefix=kopia/a":                     "kopia/a kopia/a/1 kopia/a/2",
		"&start-after=kopia/a/2":              "kopia/b restic/é f",
		"&prefix=restic/&encoding-type=url":   "restic/ restic/%C3%A9+f",
		"&prefix=nothing/here/&delimiter=%2F": "nothing/here/",
	} {
		if got := strings.Join(get(q), " "); got != want {
			t.Errorf("%s: %s", q, got)
		}
	}
	var all []string
	next := ""
	for range 10 {
		_, b, _ := do("GET", "/b?list-type=2&max-keys=2"+next, "")
		for _, k := range regexp.MustCompile("<Key>([^<]+)</").FindAllStringSubmatch(b, -1) {
			all = append(all, k[1])
		}
		n := regexp.MustCompile("<NextContinuationToken>(.*)</NextC").FindStringSubmatch(b)
		if n == nil {
			break
		}
		next = "&continuation-token=" + n[1]
	}
	if len(all) != 5 || !slices.IsSorted(all) {
		t.Errorf("in pages: %v", all)
	}
	do("POST", "/b?delete", "<Delete><Object><Key>kopia/b</Key></Object><Object><Key>gone</Key></Object></Delete>")
	if len(m.files) != 4 {
		t.Errorf("%v", m.files)
	}
}

// Our own client for S3 is another program that speaks the protocol.
func TestOurClient(t *testing.T) {
	m, address, _ := serve(t)
	p := api.BackupPlace{Name: "x", Type: api.BackupPlaceTypeS3, Url: &address, Bucket: model.Ptr("b"), Username: model.Ptr("k"), Password: model.Ptr("s"), Folder: model.Ptr("home fw")}
	f := offsite.New(filepath.Join(t.TempDir(), "x.json"), nil).Reach(p)
	defer f.Close()
	ctx := t.Context()
	big := bytes.Repeat([]byte("0123456789"), 300000)
	for i := range 3 {
		if err := f.Put(ctx, fmt.Sprintf("kopia/p%d", i), big); err != nil {
			t.Fatal(err)
		}
	}
	if b := m.files["home fw/kopia/p1"]; !bytes.Equal(b, big) {
		t.Errorf("%d bytes arrived", len(b))
	}
	if b, err := f.Get(ctx, "kopia/p1", 11, 3); err != nil || string(b) != "123" {
		t.Errorf("%q %v", b, err)
	}
	if err := f.Remove(ctx, "kopia/p0"); err != nil {
		t.Error(err)
	}
	if l, err := f.List(ctx, "kopia"); err != nil || len(l) != 2 || l[0].Size != int64(len(big)) {
		t.Errorf("%+v %v", l, err)
	}
	if l, err := f.List(ctx, ""); err != nil || len(l) != 1 || !l[0].Folder {
		t.Errorf("%+v %v", l, err)
	}
}
