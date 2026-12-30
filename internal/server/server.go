// Package server answers the NG Firewall API and serves the web interface.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/alert"
	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/ddns"
	"github.com/piwi3910/NG-Firewall/internal/diag"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/monitor"
	"github.com/piwi3910/NG-Firewall/internal/objects"
)

const maxBody = 16 << 20

// Server implements the API.
type Server struct {
	engine  *engine.Engine
	auth    *auth
	web     fs.FS
	version string
	// Monitors gives the results of the monitors.
	Monitors *monitor.Manager
	// OnSetup runs after the first password was set.
	OnSetup func()
	// FastPath says whether the rules use the kernel flow table.
	FastPath bool
	network  network
}

// New creates a server that keeps users in usersPath and serves web.
func New(e *engine.Engine, usersPath, version string, web fs.FS) (*Server, error) {
	a, err := newAuth(usersPath)
	if err != nil {
		return nil, err
	}
	s := &Server{engine: e, auth: a, web: web, version: version, OnSetup: func() {}}
	s.network.ddns = ddns.New(filepath.Join(filepath.Dir(usersPath), "ddns.json"))
	s.network.alerts = alert.New()
	s.network.devices = diag.NewDevices()
	a.onBlocked = func(addr string) {
		events.Publish("sign-in", addr, "Repeated failed sign-ins from "+addr+". It is blocked for a few minutes")
	}
	return s, nil
}

// SetupCode returns the code for the first sign-in, or nothing when done.
func (s *Server) SetupCode() string { return s.auth.code() }

func writeError(w http.ResponseWriter, err error) {
	body := api.Error{Message: sentence(err.Error())}
	code := http.StatusInternalServerError
	var se *statusError
	var problems engine.Problems
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &se):
		code = se.code
	case errors.As(err, &problems):
		code, body.Problems = http.StatusUnprocessableEntity, (*[]api.Problem)(&problems)
	case errors.Is(err, engine.ErrConflict), errors.Is(err, engine.ErrPending), errors.Is(err, engine.ErrNotPending),
		errors.Is(err, engine.ErrNoChanges), errors.Is(err, objects.ErrNotDynamic):
		code = http.StatusConflict
	case errors.Is(err, engine.ErrNoVersion), errors.Is(err, objects.ErrNotFound):
		code = http.StatusNotFound
	case errors.As(err, &tooBig):
		code = http.StatusRequestEntityTooLarge
	default:
		slog.Error("request failed", "error", err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// Handler returns the handler for HTTPS, or for the local socket.
func (s *Server) Handler(local bool) http.Handler {
	strict := api.NewStrictHandlerWithOptions(s, nil, api.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, fail(http.StatusBadRequest, "The request is not valid: %v", err))
		},
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) { writeError(w, err) },
	})
	routes := api.HandlerWithOptions(strict, api.StdHTTPServerOptions{
		BaseURL: "/api/v1",
		ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, fail(http.StatusBadRequest, "The request is not valid: %v", err))
		},
	})
	mux := http.NewServeMux()
	mux.Handle("/api/v1/", s.authenticate(local, http.MaxBytesHandler(routes, maxBody)))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, fail(http.StatusNotFound, "There is no such address in the API"))
	})
	if s.web != nil {
		mux.Handle("/", s.static())
	}
	// Browsers send the cookie by themselves, so refuse requests that another
	// site started.
	return headers(http.NewCrossOriginProtection().Handler(mux))
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// static serves the web interface. Unknown paths get the start page, because
// the interface handles its own addresses.
func (s *Server) static() http.Handler {
	files := http.FileServerFS(s.web)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if strings.HasPrefix(p, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
			if st, err := fs.Stat(s.web, p); err != nil || st.IsDir() {
				r = r.Clone(r.Context())
				r.URL.Path = "/"
			}
		}
		files.ServeHTTP(w, r)
	})
}

// ---- access ----

func (s *Server) GetSetup(context.Context, api.GetSetupRequestObject) (api.GetSetupResponseObject, error) {
	return api.GetSetup200JSONResponse{Required: s.auth.code() != ""}, nil
}

func (s *Server) CompleteSetup(ctx context.Context, r api.CompleteSetupRequestObject) (api.CompleteSetupResponseObject, error) {
	if err := s.auth.setup(from(ctx).addr, r.Body.Code, r.Body.Password); err != nil {
		return nil, err
	}
	s.OnSetup()
	return api.CompleteSetup204Response{}, nil
}

func (s *Server) CreateSession(ctx context.Context, r api.CreateSessionRequestObject) (api.CreateSessionResponseObject, error) {
	if err := s.auth.check(from(ctx).addr, r.Body.Username, r.Body.Password); err != nil {
		slog.Warn("sign-in failed", "address", from(ctx).addr)
		return nil, err
	}
	slog.Info("signed in", "user", r.Body.Username, "address", from(ctx).addr)
	token, expires := s.auth.open(r.Body.Username)
	c := http.Cookie{Name: cookieName, Value: token, Path: "/api", Expires: expires, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
	return api.CreateSession200JSONResponse{
		Body:    api.Session{Username: r.Body.Username, Token: &token, Expires: &expires},
		Headers: api.CreateSession200ResponseHeaders{SetCookie: c.String()},
	}, nil
}

func (s *Server) GetSession(ctx context.Context, _ api.GetSessionRequestObject) (api.GetSessionResponseObject, error) {
	c := from(ctx)
	out := api.GetSession200JSONResponse{Username: c.user}
	if !c.expires.IsZero() {
		out.Expires = &c.expires
	}
	return out, nil
}

func (s *Server) DeleteSession(ctx context.Context, _ api.DeleteSessionRequestObject) (api.DeleteSessionResponseObject, error) {
	s.auth.close(from(ctx).token)
	return api.DeleteSession204Response{}, nil
}

func (s *Server) ChangePassword(ctx context.Context, r api.ChangePasswordRequestObject) (api.ChangePasswordResponseObject, error) {
	c := from(ctx)
	name := c.user
	if name == "root" {
		// Root on the console can always set a new administrator password.
		name = adminUser
	} else if err := s.auth.check(c.addr, name, r.Body.Current); err != nil {
		return nil, err
	}
	if err := s.auth.setPassword(name, r.Body.New); err != nil {
		return nil, err
	}
	s.auth.closeOthers(name, c.token)
	s.OnSetup()
	return api.ChangePassword204Response{}, nil
}

// ---- configuration ----

func (s *Server) GetRunningConfig(context.Context, api.GetRunningConfigRequestObject) (api.GetRunningConfigResponseObject, error) {
	c, _ := s.engine.Running()
	return api.GetRunningConfig200JSONResponse(model.MaskSecrets(c)), nil
}

func (s *Server) GetDraft(context.Context, api.GetDraftRequestObject) (api.GetDraftResponseObject, error) {
	return api.GetDraft200JSONResponse(s.engine.Draft()), nil
}

func (s *Server) PutDraft(_ context.Context, r api.PutDraftRequestObject) (api.PutDraftResponseObject, error) {
	d, err := s.engine.SetDraft(r.Body.Revision, r.Body.Config)
	return api.PutDraft200JSONResponse(d), err
}

func (s *Server) DiscardDraft(context.Context, api.DiscardDraftRequestObject) (api.DiscardDraftResponseObject, error) {
	d, err := s.engine.Discard()
	return api.DiscardDraft200JSONResponse(d), err
}

func (s *Server) LoadVersion(_ context.Context, r api.LoadVersionRequestObject) (api.LoadVersionResponseObject, error) {
	d, err := s.engine.Load(r.Body.Version)
	return api.LoadVersion200JSONResponse(d), err
}

func (s *Server) CommitDraft(ctx context.Context, r api.CommitDraftRequestObject) (api.CommitDraftResponseObject, error) {
	if n := model.Int(r.Body.ConfirmMinutes); n < 0 || n > 60 {
		return nil, fail(http.StatusUnprocessableEntity, "The time to confirm must be between 0 and 60 minutes")
	}
	comment := model.Str(r.Body.Comment)
	if len(comment) > 500 {
		return nil, fail(http.StatusUnprocessableEntity, "The comment is too long")
	}
	v, err := s.engine.Commit(ctx, from(ctx).user, r.Body.Revision, comment, minutes(r.Body.ConfirmMinutes))
	return api.CommitDraft200JSONResponse(v), err
}

func (s *Server) ConfirmCommit(context.Context, api.ConfirmCommitRequestObject) (api.ConfirmCommitResponseObject, error) {
	v, err := s.engine.Confirm()
	return api.ConfirmCommit200JSONResponse(v), err
}

func (s *Server) CancelCommit(ctx context.Context, _ api.CancelCommitRequestObject) (api.CancelCommitResponseObject, error) {
	v, err := s.engine.Cancel(ctx)
	return api.CancelCommit200JSONResponse(v), err
}

func (s *Server) GetHistory(context.Context, api.GetHistoryRequestObject) (api.GetHistoryResponseObject, error) {
	h, err := s.engine.History()
	return api.GetHistory200JSONResponse(h), err
}

func (s *Server) GetVersion(_ context.Context, r api.GetVersionRequestObject) (api.GetVersionResponseObject, error) {
	v, err := s.engine.Version(r.Version)
	return api.GetVersion200JSONResponse(v), err
}

// ---- objects ----

func (s *Server) GetObjects(context.Context, api.GetObjectsRequestObject) (api.GetObjectsResponseObject, error) {
	return api.GetObjects200JSONResponse(s.engine.Objects().Status("")), nil
}

func (s *Server) UpdateObject(_ context.Context, r api.UpdateObjectRequestObject) (api.UpdateObjectResponseObject, error) {
	err := s.engine.Objects().Update(r.Name, model.List(r.Body.Add), model.List(r.Body.Remove), minutes(r.Body.TtlMinutes))
	st, err := s.object(r.Name, err)
	return api.UpdateObject200JSONResponse(st), err
}

func (s *Server) ReplaceObject(_ context.Context, r api.ReplaceObjectRequestObject) (api.ReplaceObjectResponseObject, error) {
	err := s.engine.Objects().Replace(r.Name, r.Body.Entries, minutes(r.Body.TtlMinutes))
	st, err := s.object(r.Name, err)
	return api.ReplaceObject200JSONResponse(st), err
}

func minutes(n *int) time.Duration { return time.Duration(max(model.Int(n), 0)) * time.Minute }

func (s *Server) object(name string, err error) (api.ObjectStatus, error) {
	if errors.Is(err, objects.ErrNotFound) || errors.Is(err, objects.ErrNotDynamic) {
		return api.ObjectStatus{}, err
	} else if err != nil {
		return api.ObjectStatus{}, fail(http.StatusUnprocessableEntity, "%s", sentence(err.Error()))
	}
	if st := s.engine.Objects().Status(name); len(st) == 1 {
		return st[0], nil
	}
	return api.ObjectStatus{}, objects.ErrNotFound
}

// Serve answers on the local socket and on the TLS listener until ctx ends.
func (s *Server) Serve(ctx context.Context, socket, tls net.Listener) error {
	serve := func(l net.Listener, local bool) (*http.Server, <-chan error) {
		h := &http.Server{
			Handler:           s.Handler(local),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       60 * time.Second,
			IdleTimeout:       2 * time.Minute,
			ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		}
		done := make(chan error, 1)
		go func() { done <- h.Serve(l) }()
		return h, done
	}
	a, aDone := serve(socket, true)
	b, bDone := serve(tls, false)
	var err error
	select {
	case <-ctx.Done():
	case err = <-aDone:
	case err = <-bDone:
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = a.Shutdown(stop), b.Shutdown(stop)
	return err
}
