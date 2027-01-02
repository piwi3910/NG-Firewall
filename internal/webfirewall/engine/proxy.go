package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
)

const (
	// bodyMemory limits what all bodies that are being read take together, so
	// many slow senders cannot fill the memory of the firewall.
	bodyMemory = 128 << 20
	bodyStep   = 64 << 10
	// bodyTime is how long a sender has for the part that is inspected.
	bodyTime = time.Minute
	// quietFor is how long the same finding from the same sender is only
	// counted, so a scan cannot push everything else out of the log.
	quietFor = 10 * time.Second
	maxQuiet = 10_000
)

type service struct {
	webfirewall.Service
	waf                            coraza.WAF
	inspected, suspicious, blocked atomic.Int64
}

// Proxy inspects requests on their way through.
type Proxy struct {
	services atomic.Pointer[map[string]*service]
	forward  *httputil.ReverseProxy
	reports  chan webfirewall.Report
	// turns has a place for each request that is inspected at the same time.
	turns chan struct{}
	held  atomic.Int64 // bytes of bodies

	configuring sync.Mutex

	mu    sync.Mutex
	quiet map[string]time.Time
}

type passKey struct{}

// pass is what goes along with an inspected request.
type pass struct{ service, source string }

// New prepares the inspection for the settings.
func New(s webfirewall.Settings) (*Proxy, error) {
	next := s.Next
	p := &Proxy{reports: make(chan webfirewall.Report, 1000), turns: make(chan struct{}, runtime.GOMAXPROCS(0)), quiet: map[string]time.Time{}}
	p.services.Store(&map[string]*service{})
	p.forward = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL = &url.URL{Scheme: "http", Host: next, Path: r.In.URL.Path, RawPath: r.In.URL.RawPath, RawQuery: r.In.URL.RawQuery, ForceQuery: r.In.URL.ForceQuery}
			r.Out.Host, r.Out.Trailer = r.In.Host, nil // no rule has seen what follows a body
			for k, v := range r.In.Header {
				if strings.HasPrefix(k, "X-Forwarded-") {
					r.Out.Header[k] = v
				}
			}
			x := r.In.Context().Value(passKey{}).(pass)
			r.Out.Header.Set(webfirewall.HeaderService, x.service)
			r.Out.Header.Set(webfirewall.HeaderSource, x.source)
		},
		Transport: &http.Transport{
			DialContext:        (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			DisableCompression: true, MaxIdleConnsPerHost: 256, IdleConnTimeout: 30 * time.Second,
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				slog.Warn("a request could not be passed on", "error", err)
			}
			w.WriteHeader(http.StatusBadGateway)
		},
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	return p, p.Configure(s)
}

// Configure takes over new settings, or keeps the earlier ones when they do
// not work. Services that did not change go on with what they counted.
func (p *Proxy) Configure(s webfirewall.Settings) error {
	p.configuring.Lock()
	defer p.configuring.Unlock()
	before := *p.services.Load()
	now := map[string]*service{}
	for _, x := range s.Services {
		if o := before[x.Name]; o != nil && reflect.DeepEqual(o.Service, x) {
			now[x.Name] = o
			continue
		}
		w, err := Compile(x)
		if err != nil {
			return err
		}
		now[x.Name] = &service{Service: x, waf: w}
	}
	p.services.Store(&now)
	for n, o := range before {
		if c, ok := o.waf.(experimental.WAFCloser); ok && now[n] != o {
			// Requests may still use it for a moment.
			time.AfterFunc(5*time.Minute, func() { _ = c.Close() })
		}
	}
	return nil
}

var errBusy = errors.New("too many bodies at the same time")

// start reads the beginning of a body, up to bodyLimit. more says that it goes
// on. free gives the memory back.
func (p *Proxy) start(r io.Reader) (body []byte, more bool, free func(), err error) {
	var taken int64
	free = func() { p.held.Add(-taken); taken = 0 }
	var b bytes.Buffer
	for {
		if p.held.Add(bodyStep) > bodyMemory {
			p.held.Add(-bodyStep)
			return nil, false, free, errBusy
		}
		taken += bodyStep
		// One byte more than the limit tells whether there is more.
		n, err := io.CopyN(&b, r, min(bodyStep, int64(bodyLimit+1-b.Len())))
		if err == io.EOF {
			return b.Bytes(), false, free, nil
		}
		if err != nil {
			return nil, false, free, err
		}
		if n == 0 || b.Len() > bodyLimit {
			return b.Bytes(), true, free, nil
		}
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, source := r.Header.Get(webfirewall.HeaderService), r.Header.Get(webfirewall.HeaderSource)
	for _, h := range []string{webfirewall.HeaderService, webfirewall.HeaderSource, headerBody} {
		r.Header.Del(h)
	}
	s := (*p.services.Load())[name]
	if s == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	s.inspected.Add(1)
	if strings.EqualFold(r.Header.Get("Expect"), "100-continue") {
		// Reading the body sends the answer to this.
		r.Header.Del("Expect")
	}

	var body []byte
	more := false
	free := func() {}
	if r.Body != nil && r.Body != http.NoBody && (kindOf(r.Header) != opaque || len(s.Files) > 0) {
		var err error
		c := http.NewResponseController(w)
		_ = c.SetReadDeadline(time.Now().Add(bodyTime))
		body, more, free, err = p.start(r.Body)
		defer free()
		switch {
		case errors.Is(err, errBusy):
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case err != nil:
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusRequestTimeout)
			return
		}
		_ = c.SetReadDeadline(time.Time{})
	}
	select {
	case p.turns <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	v := func() verdict {
		defer func() { <-p.turns }()
		read := body[:min(len(body), bodyLimit)]
		if kindOf(r.Header) == opaque {
			read = nil
		}
		v := inspect(s.waf, r, source, r.URL.RequestURI(), read, more)
		if f := uploaded(s.Files, r, body); f != nil {
			v.findings = append([]api.WebFinding{*f}, v.findings...)
			v.attack, v.status = true, http.StatusForbidden
		}
		return v
	}()
	if v.attack {
		s.suspicious.Add(1)
		x := webfirewall.Report{
			Time: time.Now(), Service: name, Action: api.EventActionAlert, Source: source, Method: cut(r.Method, 20), Host: cut(r.Host, 200),
			Path: cut(r.URL.EscapedPath(), 300), Findings: v.findings, Reference: rand.Text()[:8],
		}
		stop := s.Mode == api.WebFirewallModeBlock
		if stop {
			s.blocked.Add(1)
			x.Action = api.EventActionBlock
		}
		p.report(x)
		if stop {
			refuse(w, r, v.status, x.Reference)
			return
		}
	}
	if len(body) > 0 {
		// The size is still what the sender said.
		rest := r.Body
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), rest), rest}
	}
	// Otherwise the start of an answer closes the body of the request, which can
	// break the way to the service. HTTP/2 needs no setting for this.
	_ = http.NewResponseController(w).EnableFullDuplex()
	p.forward.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), passKey{}, pass{name, source})))
}

// report queues a report, unless the same was reported a moment ago.
func (p *Proxy) report(x webfirewall.Report) {
	rule := 0
	if len(x.Findings) > 0 {
		rule = x.Findings[0].Rule
	}
	k := fmt.Sprint(x.Source, " ", x.Service, " ", rule, " ", x.Action)
	p.mu.Lock()
	now := time.Now()
	if len(p.quiet) >= maxQuiet {
		for o, t := range p.quiet {
			if now.Sub(t) > quietFor {
				delete(p.quiet, o)
			}
		}
	}
	recent := now.Sub(p.quiet[k]) < quietFor || len(p.quiet) >= maxQuiet
	if !recent {
		p.quiet[k] = now
	}
	p.mu.Unlock()
	if recent {
		return
	}
	select {
	case p.reports <- x:
	default:
	}
}

const page = `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Request stopped</title>
<body style="font-family:system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1rem;line-height:1.5">
<h1 style="font-size:1.4rem">This request was stopped</h1>
<p>The firewall in front of this site took it for an attack. If it was a normal request, give the owner of the site this reference: <strong>%s</strong></p>
</body></html>
`

func refuse(w http.ResponseWriter, r *http.Request, status int, reference string) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, page, reference)
		return
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "Request stopped by the firewall. Reference: %s\n", reference)
}

// Status tells what was inspected.
func (p *Proxy) Status() api.WebFirewallStatus {
	version := strings.TrimPrefix(crs.Version, "v")
	out := api.WebFirewallStatus{Running: true, Rules: &version, Services: []api.WebFirewallServiceStatus{}}
	for n, s := range *p.services.Load() {
		out.Services = append(out.Services, api.WebFirewallServiceStatus{Name: n, Mode: s.Mode, Inspected: s.inspected.Load(), Suspicious: s.suspicious.Load(), Blocked: s.blocked.Load()})
	}
	slices.SortFunc(out.Services, func(a, b api.WebFirewallServiceStatus) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Run serves until ctx ends. ready is called once requests can come in.
func (p *Proxy) Run(ctx context.Context, listen, socket string, ready func()) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	control, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	failed := make(chan error, 2)
	requests := &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 20, ErrorLog: p.forward.ErrorLog}
	questions := &http.Server{Handler: p.control(), ReadHeaderTimeout: 5 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { failed <- requests.Serve(l) }()
	go func() { failed <- questions.Serve(control) }()
	ready()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Give requests that are on their way a moment.
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = requests.Shutdown(end)
	_ = questions.Close()
	return nil
}

// control answers kvguardd, which is the only one that can open the socket.
func (p *Proxy) control() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(p.Status()) })
	mux.HandleFunc("GET /reports", func(w http.ResponseWriter, r *http.Request) {
		out := json.NewEncoder(w)
		flush := http.NewResponseController(w)
		_ = flush.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case x := <-p.reports:
				if out.Encode(x) != nil || flush.Flush() != nil {
					return
				}
			}
		}
	})
	return mux
}
