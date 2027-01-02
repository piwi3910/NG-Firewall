package decrypt

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway/front"
	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// rewriter changes the requests of one connection.
type rewriter struct {
	tenants []model.HostHeaders
	ai      bool // requests to AI services go to the AI gateway
	stop    bool // or nowhere
	gateway *gateway
	source  string
	host    string // the server of the connection
}

func reaches(h model.HostHeaders, host string) bool {
	if h.Exact {
		for _, x := range h.Hosts {
			if x == host {
				return true
			}
		}
		return false
	}
	return covers(h.Hosts, host)
}

// rewrites returns what to change in requests to host, or nothing when they
// stay as they are.
func (c *chooser) rewrites(p *Policy, host string, m ctmark.Marks) *rewriter {
	if p == nil {
		return nil
	}
	r := &rewriter{host: host, stop: c.StopAi}
	if here := c.restriction(p, m); slices.ContainsFunc(here, func(h model.HostHeaders) bool { return reaches(h, host) }) {
		r.tenants = here
	}
	r.ai = p.Ai != "" && model.AiHost(host)
	if r.tenants == nil && !r.ai {
		return nil
	}
	return r
}

// restriction returns the services that only accept accounts of some tenants on a
// connection of p, without those that its device or user is left out from.
func (c *chooser) restriction(p *Policy, m ctmark.Marks) []model.HostHeaders {
	name := p.Tenants
	if name == "" && c.Proxied > 0 && m.Has(c.Proxied-1) {
		name = c.ProxyTenants
	}
	i := slices.IndexFunc(c.Tenants, func(r Restriction) bool { return r.Name == name })
	if name == "" || i < 0 {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(c.Tenants[i].Services), func(h model.HostHeaders) bool { return h.Bypass > 0 && m.Has(h.Bypass-1) })
}

// insists reports whether connections to host are opened although its apps are known to
// refuse that: their maker says so for everybody, but the service can only be restricted
// that way. Names below those of the service stay closed.
func (r *rewriter) insists(host string) bool {
	return r != nil && slices.ContainsFunc(refusing, func(n string) bool {
		return covers([]string{n}, host) && slices.ContainsFunc(r.tenants, func(h model.HostHeaders) bool { return slices.Contains(h.Hosts, n) })
	})
}

// forbidden reports whether p refuses the AI service at host, because it does
// not go through the gateway.
func (c *chooser) forbidden(p *Policy, app, host string) bool {
	if p == nil || p.Ai != api.PolicyAiGatewayOnly || model.AiHost(host) {
		return false
	}
	i, ok := c.catalog.Find(app)
	if !ok {
		return false
	}
	for _, x := range strings.Split(c.catalog.Apps[i].Category, ",") {
		if strings.TrimSpace(x) == "ai" {
			return true
		}
	}
	return false
}

// label sets the headers that tell a service which accounts it may accept.
func (r *rewriter) label(h http.Header, host string) {
	for _, x := range r.tenants {
		if !reaches(x, host) && !reaches(x, r.host) {
			continue
		}
		for name := range x.Set {
			// Some services read more headers with a number at the end.
			for k := range h {
				if strings.HasPrefix(strings.ToLower(k), strings.ToLower(name)) {
					delete(h, k)
				}
			}
		}
		// Only now, because one name can be the start of another.
		for name, value := range x.Set {
			h.Set(name, value)
		}
	}
}

// once is a listener for a single connection.
type once struct {
	conns chan net.Conn
	done  chan struct{}
	end   sync.Once
	addr  net.Addr
}

func (l *once) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *once) Close() error   { l.end.Do(func() { close(l.done) }); return nil }
func (l *once) Addr() net.Addr { return l.addr }

// pair makes a connection within this program.
func pair() (*net.UnixConn, *net.UnixConn, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var out [2]*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "pair")
		c, e := net.FileConn(f)
		_ = f.Close()
		if e != nil {
			err = errors.Join(err, e)
			continue
		}
		out[i] = c.(*net.UnixConn)
	}
	if err != nil {
		for _, c := range out {
			if c != nil {
				_ = c.Close()
			}
		}
		return nil, nil, err
	}
	return out[0], out[1], nil
}

// serve stands in for a server. What is sent to the connection it returns
// reaches the server at first, or at another connection that again makes, with
// the changes of r. It ends with ctx.
func (r *rewriter) serve(ctx context.Context, first *tls.Conn, again func(context.Context) (*tls.Conn, error)) (half, error) {
	outside, inside, err := pair()
	if err != nil {
		return nil, err
	}
	have := make(chan *tls.Conn, 1)
	have <- first
	servers := &http.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case c := <-have:
				return c, nil
			default:
				return again(ctx)
			}
		},
		ForceAttemptHTTP2: true, DisableCompression: true, IdleConnTimeout: 90 * time.Second, ExpectContinueTimeout: time.Second,
	}
	quiet := slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)
	proxy := func(t http.RoundTripper, change func(*httputil.ProxyRequest)) *httputil.ReverseProxy {
		return &httputil.ReverseProxy{
			FlushInterval: -1, Transport: t, ErrorLog: quiet,
			Rewrite: func(p *httputil.ProxyRequest) {
				p.Out.URL.RawQuery = p.In.URL.RawQuery // as it was, also when it is odd
				for _, k := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
					if v := p.In.Header[k]; v != nil {
						p.Out.Header[k] = v
					}
				}
				p.Out.Host = p.In.Host
				r.label(p.Out.Header, hostOf(p.In.Host))
				change(p)
			},
			// The client sees a connection that breaks, as without us.
			ErrorHandler: func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) },
		}
	}
	straight := proxy(servers, func(p *httputil.ProxyRequest) { p.Out.URL.Scheme, p.Out.URL.Host = "https", r.host })
	var gateway http.Handler
	if r.ai {
		gateway = proxy(r.gateway.transport, func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host = "http", "gateway"
			p.Out.Header.Set(front.SourceHeader, r.source)
			p.Out.Header.Set(front.HostHeader, hostOf(p.In.Host))
		})
	}
	s := &http.Server{
		Protocols: new(http.Protocols), ErrorLog: quiet, ReadHeaderTimeout: 0, IdleTimeout: 10 * time.Minute,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			// Otherwise the start of an answer closes the body of the request, and the
			// way to the server ends when it has not seen the end of that body yet.
			// HTTP/2 needs no setting for this.
			_ = http.NewResponseController(w).EnableFullDuplex()
			switch {
			case gateway == nil || !model.AiRequest(hostOf(q.Host), q.URL.Path):
				straight.ServeHTTP(w, q)
			case r.gateway.ready(q.Context()):
				gateway.ServeHTTP(w, q)
			case r.stop:
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Retry-After", "5")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]string{"type": "api_error", "message": "The AI gateway of the firewall does not run at the moment"}})
			default:
				straight.ServeHTTP(w, q)
			}
		}),
	}
	s.Protocols.SetHTTP1(true)
	s.Protocols.SetUnencryptedHTTP2(true)
	l := &once{conns: make(chan net.Conn, 1), done: make(chan struct{}), addr: inside.LocalAddr()}
	l.conns <- inside
	s.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateClosed || st == http.StateHijacked {
			_ = l.Close()
		}
	}
	go func() { _ = s.Serve(l) }()
	context.AfterFunc(ctx, func() {
		_ = s.Close()
		_ = inside.Close()
		servers.CloseIdleConnections()
		_ = first.Close()
	})
	return outside, nil
}

// hostOf returns a host without its port, in small letters.
func hostOf(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// gateway is the way to the AI gateway.
type gateway struct {
	transport *http.Transport

	mu   sync.Mutex
	good bool
	next time.Time // when to ask again
}

func newGateway(socket string) *gateway {
	return &gateway{transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
		},
		MaxIdleConnsPerHost: 64, IdleConnTimeout: time.Minute, DisableCompression: true,
	}}
}

// ready asks whether the gateway can take a request, at most once a second.
func (g *gateway) ready(ctx context.Context) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if time.Now().Before(g.next) {
		return g.good
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	g.good = false
	if q, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://gateway/", nil); err == nil {
		if a, err := g.transport.RoundTrip(q); err == nil {
			_, _ = io.Copy(io.Discard, a.Body)
			_ = a.Body.Close()
			g.good = a.StatusCode == http.StatusNoContent
		}
	}
	g.next = time.Now().Add(time.Second)
	return g.good
}
