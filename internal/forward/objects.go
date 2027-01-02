package forward

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/filetype"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

// What follows uses the objects that policies use too: web filters, apps and
// types of files.

// refusedApps are the apps that nobody may use through the proxy.
type refusedApps struct {
	catalog *apps.Catalog
	names   map[string]bool
}

func newRefusedApps(s Settings) *refusedApps {
	if len(s.BlockApps) == 0 {
		return &refusedApps{}
	}
	r := &refusedApps{catalog: apps.New(s.Apps), names: map[string]bool{}}
	found, err := r.catalog.Match(s.BlockApps)
	if err != nil {
		slog.Error("the proxy cannot refuse an app", "error", err)
	}
	for _, i := range found {
		r.names[r.catalog.Apps[i].Name] = true
	}
	return r
}

// use takes the objects in s over.
func (p *Proxy) use(s Settings) {
	if s.WebFilter != nil {
		p.judges.Use([]websites.Filter{*s.WebFilter})
	} else {
		p.judges.Use(nil)
	}
	p.apps.Store(newRefusedApps(s))
	p.settings.Store(&s)
}

func whyApp(name string) string { return "the proxy does not allow the app " + name }

// refusedHost says why nobody may connect to a server, by its name. app is what
// the connection is for, as far as that is known. web says that nothing later
// tells more about the website.
func (p *Proxy) refusedHost(host, app string, web bool) string {
	s := p.settings.Load()
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if s.WebFilter != nil && p.judges.Any() {
		if blocked, why := p.judges.Number(0, host, web); blocked && (web || err != nil) {
			return "the web filter " + s.WebFilter.Name + " blocks this website: " + why
		}
	}
	if r := p.apps.Load(); r.catalog != nil {
		if a, ok := r.catalog.ByHost(host); ok {
			app = a.Name
		}
		if r.names[app] {
			return whyApp(app)
		}
	}
	return ""
}

// watch looks at the first data of a connection that the proxy only passes on.
type watch struct {
	mu     sync.Mutex
	flow   *apps.Flow
	sent   uint32
	decide func(apps.Result) error
	done   bool
	err    error
}

// see takes what one side sent, and returns why it must not go on.
func (w *watch) see(fromClient bool, b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.done {
		return w.err
	}
	r, ok := w.flow.Add(fromClient, w.sent, b)
	if fromClient {
		w.sent += uint32(len(b))
	}
	if ok {
		w.done, w.err = true, w.decide(r)
	}
	return w.err
}

func (w *watch) over() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.done && w.err == nil
}

// watch returns what looks at a connection of c to a server, or nil when its
// name was enough.
func (p *Proxy) watch(c client, host, port string) *watch {
	r := p.apps.Load()
	filter := p.settings.Load().WebFilter
	if r.catalog == nil && filter == nil {
		return nil
	}
	n, _ := strconv.ParseUint(port, 10, 16)
	catalog := r.catalog
	if catalog == nil {
		catalog = &apps.Catalog{}
	}
	return &watch{flow: catalog.NewFlow(apps.TCP, uint16(n)), decide: func(x apps.Result) error {
		name := x.Host
		if name == "" {
			name = host
		}
		// The address of a server says nothing about the website.
		_, err := netip.ParseAddr(name)
		if why := p.refusedHost(name, x.App, x.App == "web" || err == nil && filter != nil && filter.StopUnnamed); why != "" {
			return p.refuse(c, net.JoinHostPort(name, port), why)
		}
		return nil
	}}
}

// watched is one side of such a connection.
type watched struct {
	net.Conn
	w      *watch
	client bool
}

func (x *watched) Read(b []byte) (int, error) {
	n, err := x.Conn.Read(b)
	if n > 0 {
		if no := x.w.see(x.client, b[:n]); no != nil {
			return 0, no
		}
	}
	return n, err
}

// WriteTo leaves the connection to the kernel once it is clear what it is for.
func (x *watched) WriteTo(to io.Writer) (int64, error) {
	var sent int64
	for b := make([]byte, 16<<10); !x.w.over(); {
		n, err := x.Read(b)
		if n > 0 {
			m, err := to.Write(b[:n])
			if sent += int64(m); err != nil {
				return sent, err
			}
		}
		if errors.Is(err, io.EOF) {
			return sent, nil
		} else if err != nil {
			return sent, err
		}
	}
	n, err := io.Copy(to, x.Conn)
	return sent + n, err
}

// both puts w between two connections, if there is something to look at.
func (w *watch) both(client, server net.Conn) (net.Conn, net.Conn) {
	if w == nil {
		return client, server
	}
	return &watched{client, w, true}, &watched{server, w, false}
}

// begin reads the beginning of a file and returns its extension if files with
// that are not allowed. rest gives all of the file. With wait it reads until that
// is clear. Otherwise it leaves that to rest when more is slow to come, which
// then fails.
func begin(list filetype.List, name, encoding string, from io.Reader, wait bool, refuse func(ext string) error) (ext string, rest io.Reader, err error) {
	h := filetype.NewHead(encoding)
	wait = wait || list.Extension(name) != ""
	var read []byte
	b := make([]byte, 4<<10)
	for clear := h.Add(nil); !clear; {
		var n int
		n, err = from.Read(b)
		read = append(read, b[:n]...)
		clear = h.Add(b[:n])
		if err != nil {
			break
		}
		if start := h.Bytes(); !clear && !wait && len(start) >= 4 && string(start[:2]) != "PK" && string(start[:2]) != "MZ" {
			return "", io.MultiReader(strings.NewReader(string(read)), &unclear{from, h, func() error {
				if ext := list.Blocks(name, h.Bytes()); ext != "" {
					return refuse(ext)
				}
				return nil
			}}), nil
		}
	}
	if errors.Is(err, io.EOF) {
		from, err = strings.NewReader(""), nil
	}
	return list.Blocks(name, h.Bytes()), io.MultiReader(strings.NewReader(string(read)), from), err
}

// unclear goes on with a file whose type does not show yet.
type unclear struct {
	io.Reader
	h      *filetype.Head
	decide func() error
}

func (u *unclear) Read(b []byte) (int, error) {
	n, err := u.Reader.Read(b)
	if u.decide != nil && u.h.Add(b[:n]) {
		if no := u.decide(); no != nil {
			return 0, no
		}
		u.decide = nil
	}
	return n, err
}

// checkFile refuses an answer with a file of a type that is not allowed.
func (p *Proxy) checkFile(c client, what string, a *http.Response) error {
	list := p.settings.Load().FileTypes
	if len(list) == 0 || a.StatusCode >= 300 || a.Request.Method == http.MethodHead || a.Body == nil {
		return nil
	}
	encoding := strings.Join(a.Header.Values("Content-Encoding"), ",")
	if !filetype.Starts(a.Header) {
		encoding = "part" // only the name tells something
	}
	no := func(ext string) error { return p.refuse(c, what, whyFile(ext)) }
	ext, rest, err := begin(list, filetype.Name(a.Header, a.Request.URL.Path), encoding, a.Body, false, no)
	if ext != "" {
		return no(ext)
	} else if err != nil {
		return err
	}
	a.Body = struct {
		io.Reader
		io.Closer
	}{rest, a.Body}
	return nil
}

// readable asks a server only for a form of compression that shows the file.
func readable(h http.Header) {
	if v := h.Values("Accept-Encoding"); len(v) > 0 {
		to := "identity"
		if strings.Contains(strings.ToLower(strings.Join(v, ",")), "gzip") {
			to = "gzip"
		}
		h.Set("Accept-Encoding", to)
	}
}
