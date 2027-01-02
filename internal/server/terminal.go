package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/cli"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	maxTerminals = 32
	// How soon a terminal closes after the session ended that opened it.
	terminalCheck = 10 * time.Second
	// A browser that takes longer for what it gets is gone.
	terminalPatience = 30 * time.Second
)

// terminal is the command line for a browser. It is no shell and no program of
// its own: the commands go to the API like the pages do, with the token of the
// user, so a terminal can never do more than its user.
type terminal struct {
	s        *Server
	c        *caller
	token    string
	firewall string
}

// OpenTerminal checks the request. The answer does the rest.
func (s *Server) OpenTerminal(ctx context.Context, r api.OpenTerminalRequestObject) (api.OpenTerminalResponseObject, error) {
	c := from(ctx)
	t := terminal{s: s, c: c, token: tokenOf(c.request), firewall: model.Str(r.Params.Firewall)}
	c.detail = t.firewall
	if t.token == "" {
		return nil, fail(http.StatusForbidden, "Open the terminal on the firewall where you signed in, and choose this one there")
	}
	if t.firewall != "" && s.Central == nil {
		return nil, fail(http.StatusNotFound, "This firewall does not manage others")
	}
	if !strings.EqualFold(c.request.Header.Get("Upgrade"), "websocket") {
		return nil, fail(http.StatusUpgradeRequired, "A terminal needs a WebSocket")
	}
	return t, nil
}

// VisitOpenTerminalResponse runs until the user leaves.
func (t terminal) VisitOpenTerminalResponse(w http.ResponseWriter) error {
	// This also refuses pages of others, because the browser sends the cookie
	// along for them if they are on another port of this firewall.
	conn, err := websocket.Accept(w, t.c.request, nil)
	if err != nil {
		slog.Debug("terminal refused", "error", err)
		return nil //nolint:nilerr // it answered already
	}
	defer func() { _ = conn.CloseNow() }()
	conn.SetReadLimit(1 << 20)
	if t.s.terminals.Add(1) > maxTerminals {
		t.s.terminals.Add(-1)
		_ = conn.Close(websocket.StatusTryAgainLater, "Too many terminals are open. Close one first")
		return nil
	}
	defer t.s.terminals.Add(-1)
	code, why := t.run(conn)
	_ = conn.Close(code, why)
	return nil
}

func (t terminal) run(conn *websocket.Conn) (websocket.StatusCode, string) {
	// The connection ends with a context that a message waits with, so messages get
	// one that lasts until the reason for closing is sent.
	whole := t.c.request.Context()
	ctx, cancel := context.WithCancelCause(whole)
	defer cancel(nil)
	host, base := t.firewall, "http://kvguard/api/v1"
	if host == "" {
		host = t.s.engine.View().System.Hostname
	} else {
		base += "/central/firewalls/" + url.PathEscape(host) + "/api"
	}
	out := &screen{ctx: whole, conn: conn}
	client, err := api.NewClient(base, api.WithHTTPClient(&http.Client{Transport: direct{
		handler: t.s.Handler(false), addr: t.c.request.RemoteAddr, token: t.token, changed: out.changed,
	}}))
	if err != nil {
		return websocket.StatusInternalError, "The terminal does not work"
	}
	line := &cli.CLI{Client: client, Out: out, OnFirewall: true}
	in, typed := io.Pipe()
	defer in.Close()
	go func() {
		for {
			kind, b, err := conn.Read(whole)
			if err != nil {
				cancel(err)
				_ = typed.CloseWithError(io.EOF)
				return
			}
			var size struct{ Cols, Rows int }
			if kind == websocket.MessageBinary {
				_, err = typed.Write(b)
			} else if json.Unmarshal(b, &size) == nil && size.Cols > 0 && size.Cols <= 1000 && size.Rows > 0 && size.Rows <= 1000 {
				line.Resize(size.Cols, size.Rows)
			}
			if err != nil {
				return // the command line ended
			}
		}
	}()
	go t.watch(ctx, cancel, "OpenTerminal")
	go alive(ctx, conn, cancel)
	fmt.Fprintf(out, "Signed in as %s. Type ? to see what you can do, and exit to leave.\r\n", t.c.Name)
	done := make(chan error, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				slog.Error("a terminal failed", "error", p, "stack", string(debug.Stack()))
				done <- errors.New("failed")
			}
		}()
		done <- line.Interactive(ctx, struct {
			io.Reader
			io.Writer
		}{in, out}, host)
	}()
	select {
	case err = <-done:
	case <-ctx.Done():
	}
	switch {
	case errors.Is(context.Cause(ctx), errSessionOver):
		return websocket.StatusPolicyViolation, "You are signed out, or your role changed"
	case err != nil:
		return websocket.StatusInternalError, "The terminal stopped because of an error"
	}
	return websocket.StatusNormalClosure, ""
}

var errSessionOver = errors.New("the session is over")

// watch ends a terminal when its user may no longer do op.
func (t terminal) watch(ctx context.Context, cancel context.CancelCauseFunc, op string) {
	tick := time.NewTicker(terminalCheck)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := &caller{request: t.c.request}
		if now.Caller, now.signedIn = t.s.auth.Lookup(t.token); allowed(op, now) != nil {
			cancel(errSessionOver)
			return
		}
	}
}

// alive ends a terminal when the browser is gone. It can wait long for an
// answer, which must not hold up watch.
func alive(ctx context.Context, conn *websocket.Conn, cancel context.CancelCauseFunc) {
	tick := time.NewTicker(terminalPatience)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		wait, stop := context.WithTimeout(ctx, terminalPatience)
		err := conn.Ping(wait)
		stop()
		if err != nil {
			cancel(err)
			return
		}
	}
}

// screen is what the user sees.
type screen struct {
	ctx  context.Context
	conn *websocket.Conn
}

func (s *screen) send(kind websocket.MessageType, b []byte) error {
	ctx, cancel := context.WithTimeout(s.ctx, terminalPatience)
	defer cancel()
	return s.conn.Write(ctx, kind, b)
}

func (s *screen) Write(b []byte) (int, error) {
	if err := s.send(websocket.MessageBinary, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// changed tells the page to look again.
func (s *screen) changed() { _ = s.send(websocket.MessageText, []byte(`{"changed":true}`)) }

// direct sends requests to the API without a network.
type direct struct {
	handler     http.Handler
	addr, token string
	changed     func()
}

func (t direct) RoundTrip(r *http.Request) (*http.Response, error) {
	q := r.Clone(r.Context())
	q.RemoteAddr, q.RequestURI, q.Host = t.addr, r.URL.RequestURI(), r.URL.Host
	q.Header.Set("Authorization", "Bearer "+t.token)
	if q.Body == nil {
		q.Body = http.NoBody
	}
	body, w := io.Pipe()
	a := &answer{header: http.Header{}, body: w, ready: make(chan struct{})}
	go func() {
		defer q.Body.Close()
		defer func() {
			if p := recover(); p != nil {
				if p != http.ErrAbortHandler { //nolint:errorlint // as net/http does
					slog.Error("a request of a terminal failed", "error", p, "stack", string(debug.Stack()))
				}
				a.WriteHeader(http.StatusInternalServerError)
				_ = w.CloseWithError(io.ErrUnexpectedEOF)
			}
		}()
		t.handler.ServeHTTP(a, q)
		a.WriteHeader(http.StatusOK)
		if q.Method != http.MethodGet && a.status < 300 {
			t.changed()
		}
		_ = w.Close()
	}()
	stop := context.AfterFunc(r.Context(), func() { _ = body.CloseWithError(r.Context().Err()) })
	select {
	case <-a.ready:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	return &http.Response{
		Status: http.StatusText(a.status), StatusCode: a.status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: a.sent, Body: answerBody{body, stop}, ContentLength: -1, Request: r,
	}, nil
}

type answerBody struct {
	*io.PipeReader
	stop func() bool
}

func (b answerBody) Close() error {
	b.stop()
	return b.PipeReader.Close()
}

// answer is a http.ResponseWriter that passes on what it gets at once.
type answer struct {
	header, sent http.Header
	status       int
	once         sync.Once
	ready        chan struct{}
	body         *io.PipeWriter
}

func (a *answer) Header() http.Header { return a.header }

func (a *answer) WriteHeader(status int) {
	if status < 200 {
		return
	}
	a.once.Do(func() {
		a.status, a.sent = status, a.header.Clone()
		close(a.ready)
	})
}

func (a *answer) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(b)
}

// Flush is there for answers that stream. Nothing is held back.
func (a *answer) Flush() {}
