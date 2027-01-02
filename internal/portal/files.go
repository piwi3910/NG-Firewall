package portal

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"

	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
)

const (
	// maxListed limits what the page shows of a folder.
	maxListed = 5000
	// maxLinks limits how many links of a folder are followed to see what they are.
	maxLinks = 200
)

// notes sends what a server or the bastion says to the page.
type notes struct {
	ctx  context.Context
	conn *websocket.Conn
}

func (n notes) Write(p []byte) (int, error) {
	if s := strings.TrimSpace(bastion.Clean(string(p))); s != "" {
		_ = n.send(map[string]string{"text": s})
	}
	return len(p), nil
}

func (n notes) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(n.ctx, patience)
	defer stop()
	return n.conn.Write(ctx, websocket.MessageText, b)
}

// files keeps the files of a server open as long as the WebSocket is. The page gets
// a key, and names it in the requests for lists and contents.
func (s *Service) files(ctx, whole context.Context, conn *websocket.Conn, way Way, x *session) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // it says nothing, but shows when the page is gone
		_, _, _ = conn.Read(whole)
		cancel()
	}()
	page := notes{whole, conn}
	return s.ssh.Files(ctx, way.SSH, x.Name, way.Address, page, func(c *sftp.Client) {
		home, err := c.Getwd()
		if err != nil {
			home = "/"
		}
		key := strings.ToLower(rand.Text())
		s.mu.Lock()
		x.key, x.files = key, c
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			x.key, x.files = "", nil
			s.mu.Unlock()
		}()
		if page.send(map[string]string{"key": key, "home": home}) != nil {
			return
		}
		ended := make(chan struct{})
		go func() {
			_ = c.Wait()
			close(ended)
		}()
		select {
		case <-ctx.Done():
		case <-ended:
		}
	})
}

// problem is an answer that the page shows.
type problem struct {
	status int
	text   string
}

func (p problem) Error() string { return p.text }

// explain says what went wrong at the server.
func explain(err error) problem {
	var p problem
	var status *sftp.StatusError
	switch {
	case errors.As(err, &p):
		return p
	case errors.Is(err, fs.ErrNotExist):
		return problem{http.StatusNotFound, "This is no longer on the server."}
	case errors.Is(err, fs.ErrPermission):
		return problem{http.StatusForbidden, "The server does not allow this."}
	case errors.Is(err, fs.ErrExist):
		return problem{http.StatusConflict, "This name exists already."}
	case errors.As(err, &status):
		return problem{http.StatusBadRequest, "The server refuses this."}
	}
	return problem{http.StatusBadGateway, "The connection to the server is lost."}
}

// withFiles finds the client of a request. The key alone is not enough: it has to be
// the same visitor.
func (s *Service) withFiles(do func(http.ResponseWriter, *http.Request, *sftp.Client, string) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Websites on the portal are on names next to this one, so that browsers send
		// the cookie along for them.
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
			http.Error(w, "Another website asks for this.", http.StatusForbidden)
			return
		}
		var c *sftp.Client
		s.mu.Lock()
		for _, x := range s.sessions {
			if x.files != nil && x.key == r.PathValue("key") && x.Token == token(r) {
				c = x.files
			}
		}
		s.mu.Unlock()
		err := error(problem{http.StatusGone, "The connection to the server is closed."})
		if c != nil {
			err = problem{http.StatusBadRequest, "This is not a full path."}
			if at := r.URL.Query().Get("path"); full(at) {
				err = do(w, r, c, path.Clean(at))
			}
		}
		if err != nil {
			p := explain(err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(p.status)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": p.text})
		}
	}
}

func full(p string) bool { return strings.HasPrefix(p, "/") && !strings.ContainsRune(p, 0) }

// Entry is something in a folder.
type Entry struct {
	Name    string    `json:"name"`
	Folder  bool      `json:"folder,omitempty"`
	Link    bool      `json:"link,omitempty"`
	Size    int64     `json:"size"`
	Changed time.Time `json:"changed"`
}

// Folder is what the page shows.
type Folder struct {
	Path    string  `json:"path"`
	Entries []Entry `json:"entries"`
	More    int     `json:"more,omitempty"` // entries that are left out
}

func list(w http.ResponseWriter, r *http.Request, c *sftp.Client, at string) error {
	all, err := c.ReadDirContext(r.Context(), at)
	if err != nil {
		return err
	}
	out, links := Folder{Path: at, Entries: []Entry{}}, 0
	for _, f := range all {
		e := Entry{Name: f.Name(), Folder: f.IsDir(), Link: f.Mode()&fs.ModeSymlink != 0, Size: f.Size(), Changed: f.ModTime().UTC()}
		if e.Link && links < maxLinks {
			links++
			if to, err := c.Stat(path.Join(at, e.Name)); err == nil {
				e.Folder, e.Size = to.IsDir(), to.Size()
			}
		}
		out.Entries = append(out.Entries, e)
	}
	slices.SortFunc(out.Entries, func(a, b Entry) int {
		if a.Folder != b.Folder {
			if a.Folder {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	if n := len(out.Entries); n > maxListed {
		out.Entries, out.More = out.Entries[:maxListed], n-maxListed
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
	return nil
}

func change(w http.ResponseWriter, r *http.Request, c *sftp.Client, at string) error {
	var q struct{ Do, To string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&q) != nil {
		return problem{http.StatusBadRequest, "The request is not valid."}
	}
	var err error
	switch q.Do {
	case "folder":
		err = c.Mkdir(at)
	case "rename":
		if !full(q.To) {
			return problem{http.StatusBadRequest, "This is not a full path."}
		}
		if _, e := c.Lstat(q.To); e == nil {
			return fs.ErrExist
		}
		err = c.Rename(at, path.Clean(q.To))
	case "delete":
		var f os.FileInfo
		if f, err = c.Lstat(at); err != nil {
			return err
		}
		if !f.IsDir() {
			err = c.Remove(at)
		} else if err = c.RemoveDirectory(at); err != nil && !errors.Is(err, fs.ErrPermission) {
			return problem{http.StatusConflict, "Only an empty folder can be deleted here."}
		}
	default:
		return problem{http.StatusBadRequest, "The request is not valid."}
	}
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
	}
	return err
}

func download(w http.ResponseWriter, r *http.Request, c *sftp.Client, at string) error {
	// Opening a pipe or a device could wait forever.
	info, err := c.Stat(at)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return problem{http.StatusBadRequest, "This is not a file."}
	}
	f, err := c.Open(at)
	if err != nil {
		return err
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(at)}))
	if info.Size() > 0 { // files of the system have contents without a size
		h.Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	if _, err := io.Copy(w, f); err != nil {
		panic(http.ErrAbortHandler) // so that the browser sees that a part is missing
	}
	return nil
}

func upload(w http.ResponseWriter, r *http.Request, c *sftp.Client, at string) error {
	how := os.O_WRONLY | os.O_CREATE
	old, err := c.Stat(at)
	switch {
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return err
	case err != nil:
		how |= os.O_EXCL
	case !old.Mode().IsRegular():
		return problem{http.StatusConflict, "Something else than a file has this name."}
	case r.URL.Query().Get("replace") == "":
		return fs.ErrExist
	default:
		how |= os.O_TRUNC
	}
	f, err := c.OpenFile(at, how)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r.Body)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		if old == nil {
			_ = c.Remove(at) // a part of a file helps nobody
		}
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
