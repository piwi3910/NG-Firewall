package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// apiPort serves the API without the web interface, for zones with access api. Only API
// keys work there: no passwords, no sessions and no setup.
type apiPort struct {
	mu   sync.Mutex
	open bool
	err  error
}

func (p *apiPort) state() (bool, *string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return false, model.Ptr(sentence(p.err.Error()))
	}
	return p.open, nil
}

func (p *apiPort) set(open bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil && (p.err == nil || p.err.Error() != err.Error()) {
		slog.Error("the port of the API cannot be opened", "error", err)
	}
	p.open, p.err = open, err
}

// onlyKeys answers requests with an API key, and what programs need to get one.
func (s *Server) onlyKeys() http.Handler {
	mux := http.NewServeMux()
	calls := s.calls()
	mux.Handle("/api/", s.identify(false, calls))
	s.agents(mux, false, calls)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, fail(http.StatusNotFound, "Only the API is here, with an API key"))
	})
	return headers(http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("Cookie")
		if agentPath(r.URL.Path) || oauthPath(r.URL.Path) {
			mux.ServeHTTP(w, r)
			return
		}
		if c, ok := s.auth.Lookup(tokenOf(r)); !ok || c.Token == "" {
			writeError(w, fail(http.StatusUnauthorized, "Send an API key as Authorization: Bearer"))
			return
		}
		mux.ServeHTTP(w, r)
	})))
}

// ServeAPI opens the port while the configuration has a zone for it, until ctx ends.
func (s *Server) ServeAPI(ctx context.Context, conf *tls.Config) {
	handler := s.onlyKeys()
	var srv *http.Server
	on := 0
	closeIt := func() {
		if srv != nil {
			stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if srv.Shutdown(stop) != nil {
				_ = srv.Close()
			}
			srv, on = nil, 0
		}
	}
	defer closeIt()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		want, c := 0, s.engine.View()
		if apiWanted(c) {
			want = model.ApiPort(c)
		}
		if want != on {
			closeIt()
			s.apiPort.set(false, nil)
		}
		if want != 0 && srv == nil {
			l, err := tls.Listen("tcp", fmt.Sprintf(":%d", want), conf)
			s.apiPort.set(err == nil, err)
			if err == nil {
				on = want
				srv = &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute,
					MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
				go func(h *http.Server, l net.Listener) { _ = h.Serve(l) }(srv, l)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
