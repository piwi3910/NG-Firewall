package forward

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ways has one transport for each client, because a connection to a server
// was allowed for that client only.
type ways struct {
	proxy *Proxy
	mu    sync.Mutex
	list  map[netip.Addr]*way
}

type way struct {
	*http.Transport
	used time.Time
}

func (w *ways) of(c client) *http.Transport {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.list == nil {
		w.list = map[netip.Addr]*way{}
	}
	x := w.list[c.addr]
	if x == nil {
		x = &way{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, to string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(to)
				if err != nil {
					return nil, err
				}
				return w.proxy.connect(ctx, c, host, port)
			},
			DisableCompression: true, MaxIdleConnsPerHost: 8, MaxIdleConns: 64, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 5 * time.Minute,
			MaxResponseHeaderBytes: 256 << 10,
		}}
		w.list[c.addr] = x
	}
	x.used = time.Now()
	return x.Transport
}

func (w *ways) tidy() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for a, x := range w.list {
		if time.Since(x.used) > 10*time.Minute {
			x.CloseIdleConnections()
			delete(w.list, a)
		}
	}
}

// forget closes what is kept for a client, because somebody else signed in.
func (w *ways) forget(a netip.Addr) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if x := w.list[a]; x != nil {
		x.CloseIdleConnections()
		delete(w.list, a)
	}
}

// queue is a listener for connections that were accepted elsewhere.
type queue struct {
	c    chan net.Conn
	done <-chan struct{}
}

func (q *queue) Accept() (net.Conn, error) {
	select {
	case c := <-q.c:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}
func (q *queue) Close() error { return nil }
func (q *queue) Addr() net.Addr {
	return &net.TCPAddr{}
}

type clientKey struct{}

// web returns what serves HTTP clients.
func (p *Proxy) web(ctx context.Context) func(net.Conn, client) {
	q := &queue{make(chan net.Conn), ctx.Done()}
	s := &http.Server{
		Handler: http.HandlerFunc(p.serveWeb), ReadHeaderTimeout: greetWithin, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 256 << 10,
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, clientKey{}, c.(*tracked).from)
		},
	}
	go func() { _ = s.Serve(q) }()
	return func(x net.Conn, _ client) {
		select {
		case q.c <- x:
		case <-ctx.Done():
			_ = x.Close()
		}
	}
}

func (p *Proxy) serveWeb(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Context().Value(clientKey{}).(client)
	s := p.settings.Load()
	if r.Method != http.MethodConnect && !r.URL.IsAbs() {
		p.own(w, r, c)
		return
	}
	if s.SignIn {
		if err := p.signedIn(r, c); err != nil {
			code := http.StatusProxyAuthRequired
			if errors.Is(err, errNoAnswer) {
				code = http.StatusServiceUnavailable
			} else {
				w.Header().Set("Proxy-Authenticate", `Basic realm="Kuvryn Guard", charset="UTF-8"`)
			}
			page(w, code, "Sign in to the proxy", err)
			return
		}
	}
	r.Header.Del("Proxy-Authorization")
	r.Header.Del("Proxy-Connection")
	switch {
	case r.Method == http.MethodConnect:
		p.tunnel(w, r, c)
	case r.URL.Host == "" || r.URL.Opaque != "":
		page(w, http.StatusBadRequest, "Not a web address", errors.New("the address has no server in it"))
	case r.URL.Scheme == "http":
		p.fetch(w, r, c)
	case r.URL.Scheme == "ftp":
		p.fetchFTP(w, r, c)
	default:
		page(w, http.StatusNotImplemented, "Not supported", errors.New("the proxy fetches http and ftp addresses. For others, programs have to ask for a connection with CONNECT"))
	}
}

func (p *Proxy) signedIn(r *http.Request, c client) error {
	kind, said, _ := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(said))
	user, password, ok := strings.Cut(string(b), ":")
	if !strings.EqualFold(kind, "basic") || err != nil || !ok {
		return errSignIn
	}
	return p.signIn(r.Context(), c, user, password)
}

func (p *Proxy) signIn(ctx context.Context, c client, user, password string) error {
	before := p.people.name(c.addr)
	if err := p.people.check(ctx, c.addr, user, password); err != nil {
		return err
	}
	if before != user {
		p.ways.forget(c.addr)
	}
	return nil
}

// own answers what somebody asks the proxy itself.
func (p *Proxy) own(w http.ResponseWriter, r *http.Request, c client) {
	s := p.settings.Load()
	if (r.URL.Path == "/proxy.pac" || r.URL.Path == "/wpad.dat") && s.Announce && c.here.IsValid() {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "max-age=3600")
		_, _ = io.WriteString(w, autoConfig(net.JoinHostPort(c.here.String(), fmt.Sprint(s.WebPort))))
		return
	}
	page(w, http.StatusBadRequest, "This is the proxy", errors.New("enter this address and port as the proxy in the settings of your device or browser, not as a website"))
}

// autoConfig is the script that tells a browser when to use the proxy. What is
// in the own network goes straight there.
func autoConfig(proxy string) string {
	return `function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || host.charAt(0) == "[" || shExpMatch(host, "*.local") || shExpMatch(host, "*.home.arpa") || shExpMatch(host, "*.internal")) return "DIRECT";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) &&
      (isInNet(host, "10.0.0.0", "255.0.0.0") || isInNet(host, "172.16.0.0", "255.240.0.0") || isInNet(host, "192.168.0.0", "255.255.0.0") ||
       isInNet(host, "127.0.0.0", "255.0.0.0") || isInNet(host, "169.254.0.0", "255.255.0.0"))) return "DIRECT";
  return "PROXY ` + proxy + `; DIRECT";
}
`
}

func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request, c client) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		page(w, http.StatusBadRequest, "Not a server", errors.New("the request needs the name and the port of a server"))
		return
	}
	if err := p.filterHost(c, host, ""); err != nil {
		page(w, http.StatusForbidden, "Blocked", err)
		return
	}
	to, err := p.connect(r.Context(), c, host, port)
	if err != nil {
		p.failed502(w, err)
		return
	}
	x, b, err := http.NewResponseController(w).Hijack()
	if err != nil {
		_ = to.Close()
		return
	}
	_ = x.SetDeadline(time.Time{})
	look := p.watch(c, host, port)
	if _, err := io.WriteString(x, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil || !passBuffered(to, b.Reader, look) {
		_, _ = x.Close(), to.Close()
		return
	}
	join(look.both(x, to))
}

// passBuffered sends on what the client said before it got an answer.
func passBuffered(to io.Writer, b *bufio.Reader, w *watch) bool {
	n := b.Buffered()
	if n == 0 {
		return true
	}
	early, err := b.Peek(n)
	if err == nil && w != nil {
		err = w.see(true, early)
	}
	if err == nil {
		_, err = to.Write(early)
	}
	return err == nil
}

func (p *Proxy) fetch(w http.ResponseWriter, r *http.Request, c client) {
	if err := p.filter(c, r.URL); err != nil {
		page(w, http.StatusForbidden, "Blocked", err)
		return
	}
	what := r.URL.Scheme + "://" + r.URL.Host + r.URL.Path
	(&httputil.ReverseProxy{
		Transport: p.ways.of(c),
		Rewrite: func(x *httputil.ProxyRequest) {
			// The address counts, whatever else the client says.
			x.Out.Host = x.In.URL.Host
			if len(p.settings.Load().FileTypes) > 0 {
				readable(x.Out.Header)
			}
		},
		FlushInterval: -1,
		ErrorLog:      slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		ModifyResponse: func(a *http.Response) error {
			if end := blockedDownload(p.settings.Load().Files, a.Header); end != "" {
				return p.refuse(c, what, whyFile(end))
			}
			return p.checkFile(c, what, a)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var no refusedError
			if errors.As(err, &no) {
				page(w, http.StatusForbidden, "Blocked", no)
				return
			}
			p.failed502(w, err)
		},
	}).ServeHTTP(w, r)
}

func (p *Proxy) failed502(w http.ResponseWriter, err error) {
	var x *net.OpError
	if errors.As(err, &x) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.HasPrefix(err.Error(), "http: ") || strings.HasPrefix(err.Error(), "net/http: ") {
		err = errors.New("the connection ended before the server answered. A policy of the firewall may have stopped it")
	}
	page(w, http.StatusBadGateway, "Not reached", err)
}

// page tells a person what went wrong.
func page(w http.ResponseWriter, code int, title string, err error) {
	why := err.Error()
	why = strings.ToUpper(why[:1]) + why[1:] + "."
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>%[1]s</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1.5rem;color:#1b2430;background:#f6f7f9}@media(prefers-color-scheme:dark){body{color:#e7ebf0;background:#11161d}}</style>
<h1>%[1]s</h1><p>%[2]s</p><p><small>Proxy of Kuvryn Guard</small></p></html>
`, html.EscapeString(title), html.EscapeString(why))
}

// fetchFTP answers a web request for an address that begins with ftp.
func (p *Proxy) fetchFTP(w http.ResponseWriter, r *http.Request, c client) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		page(w, http.StatusMethodNotAllowed, "Not supported", errors.New("the proxy only reads files with FTP here. Set it as an FTP proxy to write them"))
		return
	}
	if err := p.filter(c, r.URL); err != nil {
		page(w, http.StatusForbidden, "Blocked", err)
		return
	}
	port := r.URL.Port()
	if port == "" {
		port = "21"
	}
	s, err := p.openFTP(r.Context(), c, r.URL.Hostname(), port)
	if err != nil {
		p.failed502(w, err)
		return
	}
	defer s.close()
	defer context.AfterFunc(r.Context(), s.close)()
	user, password := "anonymous", "anonymous@"
	if r.URL.User != nil {
		user = r.URL.User.Username()
		password, _ = r.URL.User.Password()
	} else if u, pw, ok := r.BasicAuth(); ok {
		user, password = u, pw
	}
	if err := s.login(user, password); err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="FTP"`)
		page(w, http.StatusUnauthorized, "Sign in to the server", err)
		return
	}
	s.send(w, r, ftpPath(r.URL))
}

func ftpPath(u *url.URL) string {
	where, _, _ := strings.Cut(u.Path, ";type=")
	return strings.TrimPrefix(where, "/")
}
