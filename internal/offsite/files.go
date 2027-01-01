package offsite

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Entry is a file or folder at a place.
type Entry struct {
	Name   string
	Size   int64
	Time   time.Time
	Folder bool
}

// span is the header that asks for a part of a file. Without size, it is the whole rest.
func span(from, size int64) map[string]string {
	if from == 0 && size < 0 {
		return nil
	}
	if size < 0 {
		return map[string]string{"Range": fmt.Sprintf("bytes=%d-", from)}
	}
	return map[string]string{"Range": fmt.Sprintf("bytes=%d-%d", from, from+max(size, 1)-1)}
}

// cut takes that part out of b, because some servers send the whole file anyway.
func cut(status int, b []byte, from, size int64) []byte {
	if status != http.StatusPartialContent {
		b = b[min(from, int64(len(b))):]
	}
	if size >= 0 {
		b = b[:min(size, int64(len(b)))]
	}
	return b
}

// answered turns the answer to a request for a file into what get returns.
func answered(status int, b []byte, err error, from, size int64) ([]byte, error) {
	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		return nil, fs.ErrNotExist
	case status == http.StatusRequestedRangeNotSatisfiable:
		return nil, nil
	case err != nil:
		return nil, err
	}
	return cut(status, b, from, size), nil
}

// readPart reads a part of an open file, whose reads can be slow one by one.
func readPart(f io.ReaderAt, whole, from, size int64) ([]byte, error) {
	if left := max(whole-from, 0); size < 0 || size > left {
		size = left
	}
	if size > mostAnswer {
		return nil, errors.New("the file is too large")
	}
	b := make([]byte, size)
	n, err := f.ReadAt(b, from)
	if errors.Is(err, io.EOF) && n == len(b) {
		err = nil
	}
	return b[:n], err
}

func fromInfo(l []os.FileInfo) []Entry {
	var out []Entry
	for _, f := range l {
		out = append(out, Entry{f.Name(), f.Size(), f.ModTime(), f.IsDir()})
	}
	return out
}

// absent says that a folder below the one of the place does not exist yet, which is the
// same as an empty one.
func absent(folder string, err error) bool {
	return folder != "" && errors.Is(err, fs.ErrNotExist)
}

// ---- SFTP ----

func (s *sftpPlace) get(_ context.Context, name string, from, size int64) ([]byte, error) {
	f, err := s.c.Open(path.Join(s.folder, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return readPart(f, i.Size(), from, size)
}

func (s *sftpPlace) entries(ctx context.Context, folder string) ([]Entry, error) {
	l, err := s.c.ReadDirContext(ctx, path.Join(s.folder, folder))
	if absent(folder, err) {
		return nil, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the folder %s does not exist", s.folder)
	}
	return fromInfo(l), err
}

func (s *sftpPlace) makeFolder(_ context.Context, name string) error {
	return s.c.MkdirAll(path.Join(s.folder, name))
}

// ---- WebDAV ----

func (w *webDAV) get(ctx context.Context, name string, from, size int64) ([]byte, error) {
	status, b, err := w.request(ctx, http.MethodGet, name, "", span(from, size))
	return answered(status, b, err, from, size)
}

func (w *webDAV) entries(ctx context.Context, folder string) ([]Entry, error) {
	if folder != "" {
		folder += "/"
	}
	status, b, err := w.request(ctx, "PROPFIND", folder, `<?xml version="1.0"?><propfind xmlns="DAV:"><prop><resourcetype/><getcontentlength/><getlastmodified/></prop></propfind>`, map[string]string{"Depth": "1", "Content-Type": "application/xml"})
	if status == http.StatusNotFound && folder != "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var answer struct {
		XMLName xml.Name `xml:"DAV: multistatus"`
		Files   []struct {
			Where string `xml:"DAV: href"`
			Props []struct {
				Status string    `xml:"DAV: status"`
				Folder *struct{} `xml:"DAV: prop>resourcetype>collection"`
				Size   string    `xml:"DAV: prop>getcontentlength"`
				Time   string    `xml:"DAV: prop>getlastmodified"`
			} `xml:"DAV: propstat"`
		} `xml:"DAV: response"`
	}
	if err := xml.Unmarshal(b, &answer); err != nil {
		return nil, errors.New("this is not a WebDAV server")
	}
	here := strings.TrimSuffix(w.base.JoinPath(folder).Path, "/")
	var out []Entry
	for _, f := range answer.Files {
		u, err := url.Parse(strings.TrimSpace(f.Where))
		if err != nil || strings.TrimSuffix(u.Path, "/") == here {
			continue
		}
		e := Entry{Name: path.Base(u.Path)}
		for _, p := range f.Props {
			if p.Folder != nil {
				e.Folder = true
			}
			if p.Size != "" {
				e.Size, _ = strconv.ParseInt(p.Size, 10, 64)
			}
			if t, err := http.ParseTime(p.Time); err == nil {
				e.Time = t
			}
		}
		out = append(out, e)
	}
	return out, nil
}

func (w *webDAV) makeFolder(ctx context.Context, name string) error {
	// One after the other, and each can be there.
	for i, c := range name + "/" {
		if c != '/' {
			continue
		}
		if status, _, err := w.request(ctx, "MKCOL", name[:i]+"/", "", nil); err != nil && status != http.StatusMethodNotAllowed {
			return err
		}
	}
	return nil
}

// ---- S3 ----

func (s *s3) get(ctx context.Context, name string, from, size int64) ([]byte, error) {
	status, b, err := s.ask(ctx, http.MethodGet, s.folder+name, nil, nil, span(from, size))
	return answered(status, b, err, from, size)
}

func (s *s3) entries(ctx context.Context, folder string) ([]Entry, error) {
	prefix := s.folder
	if folder != "" {
		prefix += folder + "/"
	}
	var out []Entry
	next := ""
	for {
		q := [][2]string{{"delimiter", "/"}, {"list-type", "2"}, {"prefix", prefix}}
		if next != "" {
			q = append([][2]string{{"continuation-token", next}}, q...)
		}
		b, err := s.request(ctx, http.MethodGet, "", q, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			XMLName xml.Name `xml:"ListBucketResult"`
			Files   []struct {
				Key  string    `xml:"Key"`
				Size int64     `xml:"Size"`
				Time time.Time `xml:"LastModified"`
			} `xml:"Contents"`
			Folders []string `xml:"CommonPrefixes>Prefix"`
			Next    string   `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(b, &page); err != nil {
			return nil, errors.New("this is not an S3 service")
		}
		for _, f := range page.Files {
			if name := strings.TrimPrefix(f.Key, prefix); name != "" {
				out = append(out, Entry{Name: name, Size: f.Size, Time: f.Time})
			}
		}
		for _, f := range page.Folders {
			out = append(out, Entry{Name: strings.Trim(strings.TrimPrefix(f, prefix), "/"), Folder: true})
		}
		if next = page.Next; next == "" {
			return out, nil
		}
	}
}

func (s *s3) makeFolder(context.Context, string) error { return nil }

// ---- FTP ----

func (f *ftpPlace) get(_ context.Context, name string, from, size int64) ([]byte, error) {
	r, err := f.c.RetrFrom(name, uint64(from))
	if code(err) == 550 {
		return nil, fs.ErrNotExist
	} else if err != nil {
		return nil, err
	}
	var in io.Reader = io.LimitReader(r, mostAnswer)
	if size >= 0 {
		in = io.LimitReader(in, size)
	}
	b, err := io.ReadAll(in)
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	// Some servers complain when we do not want the rest, which is no reason to ask again.
	if err := r.Close(); err != nil && code(err) == 0 {
		return nil, err
	}
	return b, nil
}

func (f *ftpPlace) entries(_ context.Context, folder string) ([]Entry, error) {
	l, err := f.c.List(folder)
	if folder != "" && (code(err) == 550 || code(err) == 450) {
		return nil, nil
	}
	var out []Entry
	for _, e := range l {
		if name := path.Base(e.Name); name != "." && name != ".." {
			out = append(out, Entry{name, int64(e.Size), e.Time, e.Type.String() == "folder"})
		}
	}
	return out, err
}

func (f *ftpPlace) makeFolder(ctx context.Context, name string) error {
	for i, c := range name + "/" {
		if c != '/' {
			continue
		}
		if err := f.c.MakeDir(name[:i]); err != nil {
			// It has no answer of its own for a folder that is there.
			l, other := f.entries(ctx, strings.TrimSuffix(path.Dir(name[:i]), "."))
			if other != nil || !slices.ContainsFunc(l, func(e Entry) bool { return e.Folder && e.Name == path.Base(name[:i]) }) {
				return err
			}
		}
	}
	return nil
}

// ---- SMB ----

func (s *smbPlace) get(_ context.Context, name string, from, size int64) ([]byte, error) {
	f, err := s.share.Open(under(s.folder, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	} else if err != nil {
		return nil, smbError(err)
	}
	defer f.Close()
	i, err := f.Stat()
	if err != nil {
		return nil, smbError(err)
	}
	b, err := readPart(f, i.Size(), from, size)
	return b, smbError(err)
}

func (s *smbPlace) entries(_ context.Context, folder string) ([]Entry, error) {
	l, err := s.share.ReadDir(under(s.folder, folder))
	if absent(folder, err) {
		return nil, nil
	}
	return fromInfo(l), smbError(err)
}

func (s *smbPlace) makeFolder(_ context.Context, name string) error {
	return smbError(s.share.MkdirAll(under(s.folder, name), 0o700))
}

// ---- NFS ----

func (n *nfsPlace) get(_ context.Context, name string, from, size int64) ([]byte, error) {
	i, _, err := n.target.Lookup(n.at(name), false)
	if err != nil {
		return nil, nfsError(err)
	}
	f, err := n.target.Open(n.at(name))
	if err != nil {
		return nil, nfsError(err)
	}
	defer f.Close()
	if left := max(i.Size()-from, 0); size < 0 || size > left {
		size = left
	}
	if size > mostAnswer {
		return nil, errors.New("the file is too large")
	}
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return nil, nfsError(err)
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, nfsError(err)
	}
	return b, nil
}

func (n *nfsPlace) entries(_ context.Context, folder string) ([]Entry, error) {
	l, err := n.target.ReadDirPlus(n.at(folder))
	if absent(folder, err) {
		return nil, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the folder %s does not exist", n.folder)
	}
	var out []Entry
	for _, e := range l {
		if e.Name() != "." && e.Name() != ".." {
			out = append(out, Entry{e.Name(), e.Size(), e.ModTime(), e.IsDir()})
		}
	}
	return out, nfsError(err)
}

func (n *nfsPlace) makeFolder(_ context.Context, name string) error {
	for i, c := range name + "/" {
		if c != '/' {
			continue
		}
		if _, err := n.target.Mkdir(n.at(name[:i]), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nfsError(err)
		}
	}
	return nil
}

// ---- Google Drive ----

const driveTime = "2006-01-02T15:04:05.999Z07:00"

// quoted is s in a question to Google.
func quoted(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// inside returns the number of a folder below ours, or nothing if it does not exist.
func (g *googleDrive) inside(ctx context.Context, folder string) (string, error) {
	if folder == "" || folder == "." {
		return g.folder, nil
	}
	if id := g.folders[folder]; id != "" {
		return id, nil
	}
	parent, err := g.inside(ctx, strings.TrimSuffix(path.Dir(folder), "."))
	if err != nil || parent == "" {
		return "", err
	}
	l, err := g.find(ctx, "trashed = false and mimeType = '"+driveFolder+"' and name = "+quoted(path.Base(folder))+" and '"+parent+"' in parents")
	if err != nil || len(l) == 0 {
		return "", err
	}
	if g.folders == nil {
		g.folders = map[string]string{}
	}
	g.folders[folder] = l[0].ID
	return l[0].ID, nil
}

// numbers finds the files with a name in a folder below ours.
func (g *googleDrive) numbers(ctx context.Context, name string) (parent string, files []driveFile, err error) {
	if parent, err = g.inside(ctx, path.Dir(name)); err != nil || parent == "" {
		return "", nil, err
	}
	files, err = g.find(ctx, "trashed = false and name = "+quoted(path.Base(name))+" and '"+parent+"' in parents")
	return parent, files, err
}

func (g *googleDrive) get(ctx context.Context, name string, from, size int64) ([]byte, error) {
	_, l, err := g.numbers(ctx, name)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 {
		return nil, fs.ErrNotExist
	}
	status, b, err := g.fetch(ctx, http.MethodGet, googleAPI+"/drive/v3/files/"+url.PathEscape(l[0].ID)+"?alt=media", span(from, size))
	return answered(status, b, err, from, size)
}

func (g *googleDrive) entries(ctx context.Context, folder string) ([]Entry, error) {
	id, err := g.inside(ctx, folder)
	if err != nil || id == "" {
		return nil, err
	}
	l, err := g.find(ctx, "trashed = false and '"+id+"' in parents")
	var out []Entry
	for _, f := range l {
		size, _ := strconv.ParseInt(f.Size, 10, 64)
		t, _ := time.Parse(driveTime, f.Time)
		out = append(out, Entry{f.Name, size, t, f.Kind == driveFolder})
	}
	return out, err
}

func (g *googleDrive) makeFolder(ctx context.Context, name string) error {
	if id, err := g.inside(ctx, name); err != nil || id != "" {
		return err
	}
	up := strings.TrimSuffix(path.Dir(name), ".")
	if up != "" {
		if err := g.makeFolder(ctx, up); err != nil {
			return err
		}
	}
	parent, err := g.inside(ctx, up)
	if err != nil {
		return err
	}
	b, err := json.Marshal(map[string]any{"name": path.Base(name), "mimeType": driveFolder, "parents": []string{parent}})
	if err != nil {
		return err
	}
	_, err = g.call(ctx, http.MethodPost, googleAPI+"/drive/v3/files?fields=id", "application/json", b, nil, nil)
	return err
}

// fetch gets a file with the access of the sign-in.
func (c *cloud) fetch(ctx context.Context, method, address string, header map[string]string) (int, []byte, error) {
	r, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return 0, nil, err
	}
	r.Header.Set("Authorization", "Bearer "+c.access)
	for k, v := range header {
		r.Header.Set(k, v)
	}
	return do(c.c, r)
}

// ---- OneDrive ----

func (o *oneDrive) get(ctx context.Context, name string, from, size int64) ([]byte, error) {
	// The answer is an address somewhere else, which needs no sign-in.
	var file struct {
		Where string `json:"@microsoft.graph.downloadUrl"`
	}
	status, err := o.call(ctx, http.MethodGet, strings.TrimSuffix(o.at(name), ":"), "", nil, nil, &file)
	if status == http.StatusNotFound {
		return nil, fs.ErrNotExist
	} else if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, file.Where, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range span(from, size) {
		r.Header.Set(k, v)
	}
	status, b, err := do(o.c, r)
	return answered(status, b, err, from, size)
}

func (o *oneDrive) entries(ctx context.Context, folder string) ([]Entry, error) {
	var out []Entry
	next := o.at(folder) + "/children?$select=name,size,folder,lastModifiedDateTime&$top=200"
	for next != "" {
		if !strings.HasPrefix(next, graph+"/") {
			return nil, errors.New("the service gave an answer that is not understood")
		}
		var page struct {
			Files []struct {
				Name   string    `json:"name"`
				Size   int64     `json:"size"`
				Time   time.Time `json:"lastModifiedDateTime"`
				Folder *struct{} `json:"folder"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		status, err := o.call(ctx, http.MethodGet, next, "", nil, nil, &page)
		if status == http.StatusNotFound && o.folder+folder != "" {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, f := range page.Files {
			out = append(out, Entry{f.Name, f.Size, f.Time, f.Folder != nil})
		}
		next = page.Next
	}
	return out, nil
}

// makeFolder has nothing to do, because a file makes its folders.
func (o *oneDrive) makeFolder(context.Context, string) error { return nil }

// ---- Dropbox ----

func (d *dropbox) get(ctx context.Context, name string, from, size int64) ([]byte, error) {
	arg, err := ascii(map[string]any{"path": "/" + under(d.folder, name)})
	if err != nil {
		return nil, err
	}
	h := map[string]string{"Dropbox-API-Arg": arg}
	for k, v := range span(from, size) {
		h[k] = v
	}
	status, b, err := d.fetch(ctx, http.MethodPost, dropboxContent+"/2/files/download", h)
	if status == http.StatusConflict && bytes.Contains(b, []byte("not_found")) {
		return nil, fs.ErrNotExist
	}
	return answered(status, b, err, from, size)
}

func (d *dropbox) entries(ctx context.Context, folder string) ([]Entry, error) {
	where := under(d.folder, folder)
	if where != "" {
		where = "/" + where
	}
	what, arg := "list_folder", map[string]any{"path": where}
	var out []Entry
	for {
		var page struct {
			Files []struct {
				Tag  string    `json:".tag"`
				Name string    `json:"name"`
				Size int64     `json:"size"`
				Time time.Time `json:"server_modified"`
			} `json:"entries"`
			Cursor string `json:"cursor"`
			More   bool   `json:"has_more"`
		}
		status, err := d.ask(ctx, what, arg, &page)
		if status == http.StatusConflict && strings.Contains(err.Error(), "path/not_found") {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, f := range page.Files {
			out = append(out, Entry{f.Name, f.Size, f.Time, f.Tag == "folder"})
		}
		if !page.More {
			return out, nil
		}
		what, arg = "list_folder/continue", map[string]any{"cursor": page.Cursor}
	}
}

// makeFolder has nothing to do, because a file makes its folders.
func (d *dropbox) makeFolder(context.Context, string) error { return nil }
