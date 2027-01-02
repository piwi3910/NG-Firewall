// Package s3serve offers files over the protocol of Amazon S3, as far as Velero and Kopia
// use it. They only write to such a service, and with this they reach every place that the
// firewall can store something at, without knowing its passwords.
package s3serve

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/offsite"
)

// Files are where the objects of a bucket are.
type Files interface {
	Put(ctx context.Context, name string, data []byte) error
	Get(ctx context.Context, name string, from, size int64) ([]byte, error)
	List(ctx context.Context, folder string) ([]offsite.Entry, error)
	Stat(ctx context.Context, name string) (offsite.Entry, error)
	Remove(ctx context.Context, name string) error
}

const (
	// largest is more than Kopia puts into one object.
	largest  = 128 << 20
	pageSize = 1000
	stamp    = "2006-01-02T15:04:05.000Z"
)

// Server is a handler for HTTP. The name of a bucket is the key of Buckets.
type Server struct {
	// Key is what a request has to name as its access key. The signature is not checked,
	// so the key itself is the secret.
	Key string
	// Bucket returns the files of a bucket, or nothing when there is none.
	Bucket func(name string) Files

	mu    sync.Mutex
	parts map[string]map[int][]byte // of uploads in several parts
}

type failure struct {
	XMLName xml.Name `xml:"Error"`
	Code    string
	Message string
	status  int
}

func (f *failure) Error() string { return f.Message }

func fail(status int, code, message string) error {
	return &failure{Code: code, Message: message, status: status}
}

var errNoKey = fail(http.StatusNotFound, "NoSuchKey", "There is no such object")

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	err := s.serve(w, r)
	if err == nil {
		return
	}
	var f *failure
	switch {
	case errors.As(err, &f):
	case errors.Is(err, fs.ErrNotExist):
		f = errNoKey.(*failure)
	default:
		slog.Warn("the place for backups of virtual machines and containers", "error", err, "method", r.Method, "file", r.URL.Path)
		// They try this again some times, and then show the message.
		f = &failure{Code: "InternalError", Message: err.Error(), status: http.StatusInternalServerError}
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(f.status)
		return
	}
	answer(w, f.status, f)
}

func answer(w http.ResponseWriter, status int, v any) {
	b, err := xml.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, xml.Header)
	_, _ = w.Write(b)
}

// allowed reads the access key out of the signature.
func (s *Server) allowed(r *http.Request) bool {
	_, rest, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
	key, _, _ := strings.Cut(rest, "/")
	return s.Key != "" && subtle.ConstantTimeCompare([]byte(key), []byte(s.Key)) == 1
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) error {
	if !s.allowed(r) {
		return fail(http.StatusForbidden, "InvalidAccessKeyId", "The access key is not the right one")
	}
	bucket, name, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	files := s.Bucket(bucket)
	if files == nil {
		return fail(http.StatusNotFound, "NoSuchBucket", "There is no such bucket")
	}
	q := r.URL.Query()
	if name == "" {
		switch {
		case r.Method == http.MethodHead:
			return nil
		case r.Method == http.MethodPost && q.Has("delete"):
			return deleteSeveral(w, r, files)
		case r.Method == http.MethodGet && q.Has("location"):
			answer(w, http.StatusOK, struct {
				XMLName xml.Name `xml:"LocationConstraint"`
			}{})
			return nil
		case r.Method == http.MethodGet && (q.Get("list-type") == "2" || len(q) == 0 || q.Has("prefix")):
			return list(w, r, bucket, files, q)
		}
		return fail(http.StatusNotImplemented, "NotImplemented", "This is not possible here")
	}
	// Names become paths on other machines.
	if slices.ContainsFunc(strings.Split(name, "/"), func(p string) bool { return p == "" || p == "." || p == ".." || strings.ContainsAny(p, "\\\x00\r\n") }) {
		return fail(http.StatusBadRequest, "InvalidArgument", "This name is not possible")
	}
	switch r.Method {
	case http.MethodHead:
		e, err := files.Stat(r.Context(), name)
		if err != nil {
			return err
		}
		describe(w, e)
		w.Header().Set("Content-Length", strconv.FormatInt(e.Size, 10))
		return nil
	case http.MethodGet:
		if len(q) > 1 || len(q) == 1 && !q.Has("x-id") {
			break
		}
		return get(w, r, files, name)
	case http.MethodDelete:
		if id := q.Get("uploadId"); id != "" {
			s.mu.Lock()
			delete(s.parts, id)
			s.mu.Unlock()
		} else if err := files.Remove(r.Context(), name); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	case http.MethodPut:
		if r.Header.Get("X-Amz-Copy-Source") != "" || q.Has("retention") || q.Has("tagging") || q.Has("acl") {
			break
		}
		b, err := body(r)
		if err != nil {
			return err
		}
		if id := q.Get("uploadId"); id != "" {
			err = s.part(id, q.Get("partNumber"), b)
		} else {
			err = files.Put(r.Context(), name, b)
		}
		if err != nil {
			return err
		}
		w.Header().Set("ETag", tag(b))
		return nil
	case http.MethodPost:
		switch {
		case q.Has("uploads"):
			return s.begin(w, bucket, name)
		case q.Has("uploadId"):
			return s.finish(w, r, bucket, name, files, q.Get("uploadId"))
		}
	}
	return fail(http.StatusNotImplemented, "NotImplemented", "This is not possible here")
}

func tag(b []byte) string {
	h := md5.Sum(b)
	return `"` + hex.EncodeToString(h[:]) + `"`
}

// entryTag changes with the file, without reading it.
func entryTag(e offsite.Entry) string {
	return tag(fmt.Appendf(nil, "%s %d %d", e.Name, e.Size, e.Time.UnixNano()))
}

func describe(w http.ResponseWriter, e offsite.Entry) {
	w.Header().Set("Last-Modified", e.Time.UTC().Format(http.TimeFormat))
	w.Header().Set("ETag", entryTag(e))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Type", "application/octet-stream")
}

// body reads what is stored. The libraries put signatures between its parts.
func body(r *http.Request) ([]byte, error) {
	in := http.MaxBytesReader(nil, r.Body, largest+largest/16)
	if !strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
		return io.ReadAll(in)
	}
	var out bytes.Buffer
	if n, err := strconv.Atoi(r.Header.Get("X-Amz-Decoded-Content-Length")); err == nil && n >= 0 && n <= largest {
		out.Grow(n)
	}
	wrong := fail(http.StatusBadRequest, "IncompleteBody", "The parts of the request are not complete")
	for b := bufio.NewReaderSize(in, 64<<10); ; {
		line, err := b.ReadSlice('\n')
		if err != nil {
			return nil, wrong
		}
		size, _, _ := strings.Cut(strings.TrimSpace(string(line)), ";")
		n, err := strconv.ParseInt(size, 16, 64)
		if err != nil || n < 0 || n > largest {
			return nil, wrong
		}
		if n == 0 {
			break // what follows are checksums
		}
		if _, err := io.CopyN(&out, b, n); err != nil {
			return nil, wrong
		}
		if end, err := b.ReadSlice('\n'); err != nil || len(bytes.TrimSpace(end)) > 0 {
			return nil, wrong
		}
	}
	if n := r.Header.Get("X-Amz-Decoded-Content-Length"); n != "" && n != strconv.Itoa(out.Len()) {
		return nil, wrong
	}
	return out.Bytes(), nil
}

func get(w http.ResponseWriter, r *http.Request, files Files, name string) error {
	e, err := files.Stat(r.Context(), name)
	if err != nil {
		return err
	}
	from, size, part := int64(0), e.Size, false
	if h := r.Header.Get("Range"); h != "" {
		a, b, ok := strings.Cut(strings.TrimPrefix(h, "bytes="), "-")
		last := e.Size - 1
		if a == "" {
			n, err := strconv.ParseInt(b, 10, 64)
			ok = ok && err == nil
			from = max(e.Size-n, 0)
		} else {
			from, err = strconv.ParseInt(a, 10, 64)
			ok = ok && err == nil && from >= 0
			if b != "" {
				n, err := strconv.ParseInt(b, 10, 64)
				ok = ok && err == nil
				last = min(n, last)
			}
		}
		if !ok || from > last {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", e.Size))
			return fail(http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The object does not have this part")
		}
		size, part = last-from+1, true
	}
	b := []byte{}
	if size > 0 {
		if b, err = files.Get(r.Context(), name, from, size); err != nil {
			return err
		}
	}
	if int64(len(b)) != size {
		return fmt.Errorf("the place sent %d of %d bytes of %s", len(b), size, name)
	}
	describe(w, e)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	if part {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, from+size-1, e.Size))
		w.WriteHeader(http.StatusPartialContent)
	}
	_, _ = w.Write(b)
	return nil
}

type object struct {
	Key          string
	LastModified string
	ETag         string
	Size         int64
	StorageClass string
}

type prefix struct{ Prefix string }

type listing struct {
	XMLName               xml.Name `xml:"ListBucketResult"`
	Name                  string
	Prefix                string
	Delimiter             string `xml:",omitempty"`
	MaxKeys, KeyCount     int
	IsTruncated           bool
	EncodingType          string `xml:",omitempty"`
	NextContinuationToken string `xml:",omitempty"`
	Contents              []object
	CommonPrefixes        []prefix
}

func list(w http.ResponseWriter, r *http.Request, bucket string, files Files, q url.Values) error {
	out := listing{Name: bucket, Prefix: q.Get("prefix"), Delimiter: q.Get("delimiter"), MaxKeys: pageSize}
	if n, err := strconv.Atoi(q.Get("max-keys")); err == nil && n > 0 && n < pageSize {
		out.MaxKeys = n
	}
	if out.Delimiter != "" && out.Delimiter != "/" {
		return fail(http.StatusNotImplemented, "NotImplemented", "Only / separates folders here")
	}
	folder := ""
	if i := strings.LastIndex(out.Prefix, "/"); i >= 0 {
		folder = out.Prefix[:i]
	}
	type item struct {
		key    string
		folder bool
		offsite.Entry
	}
	var all []item
	var walk func(folder string) error
	walk = func(folder string) error {
		l, err := files.List(r.Context(), folder)
		if err != nil {
			return err
		}
		for _, e := range l {
			key := e.Name
			if folder != "" {
				key = folder + "/" + e.Name
			}
			if e.Folder {
				key += "/"
			}
			switch {
			case !strings.HasPrefix(key, out.Prefix) && !(e.Folder && strings.HasPrefix(out.Prefix, key)):
			case e.Folder && out.Delimiter == "":
				if err := walk(strings.TrimSuffix(key, "/")); err != nil {
					return err
				}
			default:
				all = append(all, item{key, e.Folder, e})
			}
		}
		return nil
	}
	if err := walk(folder); err != nil {
		return err
	}
	slices.SortFunc(all, func(a, b item) int { return strings.Compare(a.key, b.key) })
	after := q.Get("start-after")
	if t := q.Get("continuation-token"); t != "" {
		b, err := hex.DecodeString(t)
		if err != nil {
			return fail(http.StatusBadRequest, "InvalidArgument", "This is no token of ours")
		}
		after = string(b)
	}
	code := func(s string) string { return s }
	if q.Get("encoding-type") == "url" {
		out.EncodingType = "url"
		code = func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "%2F", "/") }
	}
	last := ""
	for _, i := range all {
		if i.key <= after {
			continue
		}
		if out.KeyCount == out.MaxKeys {
			out.IsTruncated, out.NextContinuationToken = true, hex.EncodeToString([]byte(last))
			break
		}
		out.KeyCount++
		last = i.key
		if i.folder {
			out.CommonPrefixes = append(out.CommonPrefixes, prefix{code(i.key)})
		} else {
			out.Contents = append(out.Contents, object{code(i.key), i.Time.UTC().Format(stamp), entryTag(i.Entry), i.Size, "STANDARD"})
		}
	}
	out.Prefix = code(out.Prefix)
	answer(w, http.StatusOK, out)
	return nil
}

func deleteSeveral(w http.ResponseWriter, r *http.Request, files Files) error {
	b, err := body(r)
	if err != nil {
		return err
	}
	var in struct {
		Objects []struct{ Key string } `xml:"Object"`
	}
	if err := xml.Unmarshal(b, &in); err != nil {
		return fail(http.StatusBadRequest, "MalformedXML", "The list is not complete")
	}
	type key struct{ Key string }
	out := struct {
		XMLName xml.Name `xml:"DeleteResult"`
		Deleted []key
	}{}
	for _, o := range in.Objects {
		if strings.Contains("/"+o.Key+"/", "/../") {
			return fail(http.StatusBadRequest, "InvalidArgument", "This name is not possible")
		}
		if err := files.Remove(r.Context(), o.Key); err != nil {
			return err
		}
		out.Deleted = append(out.Deleted, key(o))
	}
	answer(w, http.StatusOK, out)
	return nil
}

// Few things are large enough to come in parts, so these stay in memory.

func (s *Server) begin(w http.ResponseWriter, bucket, name string) error {
	id := rand.Text()
	s.mu.Lock()
	if s.parts == nil || len(s.parts) > 16 {
		s.parts = map[string]map[int][]byte{} // those before were given up
	}
	s.parts[id] = map[int][]byte{}
	s.mu.Unlock()
	answer(w, http.StatusOK, struct {
		XMLName               xml.Name `xml:"InitiateMultipartUploadResult"`
		Bucket, Key, UploadId string
	}{Bucket: bucket, Key: name, UploadId: id})
	return nil
}

var errNoUpload = fail(http.StatusNotFound, "NoSuchUpload", "There is no such upload")

func (s *Server) part(id, number string, b []byte) error {
	n, err := strconv.Atoi(number)
	if err != nil {
		return fail(http.StatusBadRequest, "InvalidArgument", "The part has no number")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.parts[id]
	if p == nil {
		return errNoUpload
	}
	size := len(b)
	for _, o := range p {
		size += len(o)
	}
	if size > largest {
		return fail(http.StatusBadRequest, "EntityTooLarge", "The object is too large")
	}
	p[n] = b
	return nil
}

func (s *Server) finish(w http.ResponseWriter, r *http.Request, bucket, name string, files Files, id string) error {
	s.mu.Lock()
	p := s.parts[id]
	s.mu.Unlock()
	if p == nil {
		return errNoUpload
	}
	var b []byte
	for _, n := range slices.Sorted(maps.Keys(p)) {
		b = append(b, p[n]...)
	}
	if err := files.Put(r.Context(), name, b); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.parts, id)
	s.mu.Unlock()
	answer(w, http.StatusOK, struct {
		XMLName           xml.Name `xml:"CompleteMultipartUploadResult"`
		Bucket, Key, ETag string
	}{Bucket: bucket, Key: name, ETag: tag(b)})
	return nil
}

// Wait is how long a program may take to send a request.
const Wait = 10 * time.Minute
