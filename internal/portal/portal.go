package portal

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"

	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	reportEvery = 5 * time.Second
	// patience is how long a browser may take to answer before it counts as gone.
	patience    = 30 * time.Second
	maxSessions = 500
	maxPerUser  = 20
)

// Service answers the proxy.
type Service struct {
	control *bastion.Client
	ssh     *bastion.Service
	web     fs.FS
	// own tells whether the firewall has an address. Screens never lead there.
	own func(netip.Addr) bool

	mu       sync.Mutex
	sessions map[string]*session
	kick     chan struct{}
}

type session struct {
	Session
	end context.CancelCauseFunc
	// key is what the page names files with that it opened. The client is there once
	// the server is.
	key   string
	files *sftp.Client
	// shared is the terminal, which the user can share.
	shared *shared
}

// New returns a service that asks the control service on two sockets: its own, and
// that of the SSH bastion for terminals. web has the page.
func New(socket, ssh, recordings string, web fs.FS) *Service {
	return create(socket, ssh, recordings, web, own)
}

func create(socket, ssh, recordings string, web fs.FS, own func(netip.Addr) bool) *Service {
	return &Service{control: bastion.NewClient(socket), ssh: bastion.NewPortal(ssh, recordings, own), web: web, own: own, sessions: map[string]*session{}, kick: make(chan struct{}, 1)}
}

// own looks at the addresses of now, because another network can give new ones.
func own(ip netip.Addr) bool {
	all, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, a := range all {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap().WithZone("") == ip {
			return true
		}
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast()
}

// Serve answers requests until ctx ends.
func (s *Service) Serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
		BaseContext: func(net.Listener) context.Context { return ctx }, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	context.AfterFunc(ctx, func() { _ = srv.Close() })
	go s.ssh.Report(ctx)
	go s.report(ctx)
	if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// policy lets the page load only its own files, and show pictures that it makes. The
// program for RDP is WebAssembly.
const policy = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// Handler answers everything on the name of the portal but the sign-in.
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/page", s.page)
	mux.HandleFunc("POST /api/code", s.code)
	mux.HandleFunc("GET /api/ssh", s.open(SSH))
	mux.HandleFunc("GET /api/vnc", s.open(VNC))
	mux.HandleFunc("GET /api/rdp", s.open(RDP))
	mux.HandleFunc("GET /api/files", s.open(Files))
	mux.HandleFunc("GET /api/join", s.open(Join))
	mux.HandleFunc("GET /api/files/{key}", s.withFiles(list))
	mux.HandleFunc("POST /api/files/{key}", s.withFiles(change))
	mux.HandleFunc("GET /api/files/{key}/content", s.withFiles(download))
	mux.HandleFunc("PUT /api/files/{key}/content", s.withFiles(upload))
	mux.HandleFunc("/api/", http.NotFound)
	files := http.FileServerFS(s.web)
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		// Their names change with their contents.
		w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /{file}", func(w http.ResponseWriter, r *http.Request) {
		if name := r.PathValue("file"); name != "favicon.png" && name != "apple-touch-icon.png" {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /{$}", files.ServeHTTP)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func token(r *http.Request) string { return r.Header.Get(render.PortalToken) }

// refuse answers with what the user may know.
func refuse(w http.ResponseWriter, err error) {
	var no *bastion.Refusal
	status, text := http.StatusServiceUnavailable, bastion.ErrNoAnswer.Error()
	if errors.As(err, &no) {
		status, text = http.StatusForbidden, no.Message
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": text})
}

func (s *Service) page(w http.ResponseWriter, r *http.Request) {
	var p Page
	if err := s.control.Ask("/page", Visitor{token(r)}, &p); err != nil {
		refuse(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p)
}

// code lets an SSH program in that shows a code to its user.
func (s *Service) code(w http.ResponseWriter, r *http.Request) {
	if elsewhere(w, r) {
		return
	}
	q := Code{}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&q) != nil {
		http.Error(w, "The request is not valid.", http.StatusBadRequest)
		return
	}
	q.Token = token(r)
	var p Program
	if err := s.control.Ask("/code", q, &p); err != nil {
		refuse(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p)
}

// elsewhere refuses requests of other websites. Those on the portal are on names next
// to this one, so that browsers send the cookie along for them.
func elsewhere(w http.ResponseWriter, r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	origin, err := url.Parse(r.Header.Get("Origin"))
	if (site == "" || site == "same-origin") && err == nil && (origin.Host == "" || origin.Host == r.Host) && r.Header.Get("Origin") != "null" {
		return false
	}
	http.Error(w, "Another website asks for this.", http.StatusForbidden)
	return true
}

// reasonOf is short enough for the end of a WebSocket.
func reasonOf(err error) string {
	s := "The firewall does not answer. Try again in a minute"
	var no *bastion.Refusal
	if errors.As(err, &no) && no.Message != "" {
		s = strings.ToUpper(no.Message[:1]) + no.Message[1:]
	}
	if len(s) > 120 {
		s = strings.ToValidUTF8(s[:117], "") + "..."
	}
	return s
}

// open connects a browser to a server.
func (s *Service) open(kind Kind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "This needs a WebSocket.", http.StatusUpgradeRequired)
			return
		}
		// It refuses pages on other names, such as those of websites on the portal.
		// Browsers send the cookie along for them.
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			slog.Debug("a page of another site is refused", "error", err)
			return // it answered already
		}
		defer func() { _ = conn.CloseNow() }()
		conn.SetReadLimit(4 << 20)
		q := Open{Token: token(r), Kind: kind, Name: r.URL.Query().Get("name")}
		var with *shared
		if kind == Join {
			if with = s.sharedAs(r.URL.Query().Get("key")); with == nil {
				_ = conn.Close(websocket.StatusPolicyViolation, "This terminal is no longer shared")
				return
			}
			q.Name, q.Of = with.server, with.user
		}
		var way Way
		if err := s.control.Ask("/open", q, &way); err != nil {
			_ = conn.Close(websocket.StatusPolicyViolation, reasonOf(err))
			return
		}
		x := &session{Session: Session{ID: strings.ToLower(rand.Text()[:12]), Token: q.Token, Kind: kind, Name: q.Name, User: way.User, Address: way.Address, Started: time.Now().UTC()}}
		ctx, cancel := context.WithCancelCause(r.Context())
		defer cancel(nil)
		x.end = cancel
		if !s.begin(x) {
			_ = conn.Close(websocket.StatusTryAgainLater, "Too many terminals and screens are open. Close one first")
			return
		}
		defer s.finish(x)
		go alive(ctx, conn, cancel)
		switch kind {
		case SSH:
			err = s.terminal(ctx, r.Context(), conn, way, x)
		case Join:
			err = with.serve(ctx, r.Context(), conn, way.User)
		case Files:
			err = s.files(ctx, r.Context(), conn, way, x)
		case RDP:
			err = s.desktop(ctx, r.Context(), conn, way)
		default:
			err = s.screen(ctx, r.Context(), conn, way)
		}
		var why *bastion.Refusal
		switch {
		case errors.As(context.Cause(ctx), &why):
			_ = conn.Close(websocket.StatusPolicyViolation, reasonOf(why))
		case err != nil:
			_ = conn.Close(websocket.StatusInternalError, reasonOf(err))
		default:
			_ = conn.Close(websocket.StatusNormalClosure, "")
		}
	}
}

func (s *Service) begin(x *session) bool {
	s.mu.Lock()
	n := 0
	for _, o := range s.sessions {
		if o.User == x.User {
			n++
		}
	}
	ok := n < maxPerUser && len(s.sessions) < maxSessions
	if ok {
		s.sessions[x.ID] = x
	}
	s.mu.Unlock()
	s.changed()
	return ok
}

func (s *Service) finish(x *session) {
	s.mu.Lock()
	delete(s.sessions, x.ID)
	s.mu.Unlock()
	s.changed()
}

func (s *Service) changed() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// report tells the control service what is open, and ends what it says. While the
// control service starts again, everything goes on.
func (s *Service) report(ctx context.Context) {
	t := time.NewTicker(reportEvery)
	defer t.Stop()
	for {
		q := Report{Sessions: []Session{}}
		s.mu.Lock()
		for _, x := range s.sessions {
			q.Sessions = append(q.Sessions, x.Session)
		}
		s.mu.Unlock()
		var o Orders
		if err := s.control.Ask("/report", q, &o); err != nil {
			slog.Warn("the control service does not answer", "error", err)
		}
		s.mu.Lock()
		for id, why := range o.End {
			if x := s.sessions[id]; x != nil {
				x.end(&bastion.Refusal{Message: why})
			}
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-s.kick:
		case <-t.C:
		}
	}
}

// alive ends a session when the browser is gone, and keeps the proxy from closing
// a connection where nothing happens.
func alive(ctx context.Context, conn *websocket.Conn, cancel context.CancelCauseFunc) {
	t := time.NewTicker(patience)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		wait, stop := context.WithTimeout(ctx, patience)
		err := conn.Ping(wait)
		stop()
		if err != nil {
			cancel(err)
			return
		}
	}
}

// ---- terminals ----

// keys is what the user types and sees. Messages of text say how large the window is.
type keys struct {
	io.Reader
	ctx    context.Context
	conn   *websocket.Conn
	cancel func()
}

func (k keys) Write(b []byte) (int, error) {
	ctx, stop := context.WithTimeout(k.ctx, patience)
	defer stop()
	if err := k.conn.Write(ctx, websocket.MessageBinary, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (k keys) Close() error {
	k.cancel()
	return nil
}

func size(b []byte) ([2]int, bool) {
	var x struct{ Cols, Rows int }
	ok := json.Unmarshal(b, &x) == nil && x.Cols > 0 && x.Cols <= 1000 && x.Rows > 0 && x.Rows <= 1000
	return [2]int{x.Cols, x.Rows}, ok
}

// terminal runs a shell. whole lasts until the reason for the end is sent, because
// a connection ends with the context that a message waits with.
func (s *Service) terminal(ctx, whole context.Context, conn *websocket.Conn, way Way, x *session) error {
	first, stop := context.WithTimeout(whole, patience)
	kind, b, err := conn.Read(first)
	stop()
	at, ok := size(b)
	if err != nil || kind != websocket.MessageText || !ok {
		return &bastion.Refusal{Message: "the browser did not say how large the window is"}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in, typed := io.Pipe()
	resize := make(chan [2]int)
	var sh *shared
	sh = newShared(x, typed, func() { // draw the screen again for who joins
		for _, d := range []int{1, 0} {
			to := sh.sizeNow()
			select {
			case resize <- [2]int{to[0], to[1] - d}:
			case <-ctx.Done():
				return
			}
		}
	}, notes{whole, conn})
	sh.size = at
	s.mu.Lock()
	x.shared = sh
	s.mu.Unlock()
	defer sh.stop()
	go func() {
		defer close(resize)
		defer typed.Close()
		for {
			kind, b, err := conn.Read(whole)
			if err != nil {
				cancel()
				return
			}
			if kind == websocket.MessageBinary {
				if _, err := typed.Write(b); err != nil {
					return
				}
			} else if at, ok := size(b); ok {
				sh.resize(at)
				select {
				case resize <- at:
				case <-ctx.Done():
				}
			} else {
				sh.order(b)
			}
		}
	}()
	context.AfterFunc(ctx, func() { _ = in.CloseWithError(io.EOF) })
	done := make(chan error, 1)
	go func() {
		done <- s.ssh.Open(way.SSH, x.Name, way.Address, bastion.Terminal{ReadWriteCloser: sh.watch(keys{in, whole, conn, cancel}), Columns: at[0], Rows: at[1], Resize: resize})
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return nil
	}
}

// ---- screens ----

// screen passes the VNC protocol on, which the page speaks itself.
func (s *Service) screen(ctx, whole context.Context, conn *websocket.Conn, way Way) error {
	up, err := bastion.Dial(ctx, way.To, s.own)
	if err != nil {
		return &bastion.Refusal{Message: "this computer does not answer. It may be off, or share no screen"}
	}
	defer up.Close()
	context.AfterFunc(ctx, func() { _ = up.Close() })
	return pass(ctx, up, websocket.NetConn(whole, conn, websocket.MessageBinary))
}

// pass connects two sides until one ends.
func pass(ctx context.Context, up, down net.Conn) error {
	done := make(chan struct{}, 2)
	for _, x := range [][2]net.Conn{{up, down}, {down, up}} {
		go func() {
			_, _ = io.Copy(x[0], x[1])
			done <- struct{}{}
		}()
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}
