// Package front is the part of the AI gateway that devices reach. It finds out
// who asks, says so to Fast LLM Proxy behind it, and lets nothing else through
// that says who somebody is.
package front

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// CallerHeader tells Fast LLM Proxy who asks. AdminHeader signs in to its
// screens.
const (
	CallerHeader = "X-Fastllm-Caller"
	AdminHeader  = "X-Fastllm-Admin"
	// SourceHeader and HostHeader come with a request that the firewall took
	// from its way: who sent it, and the service it was for.
	SourceHeader = "X-Ngfw-Source"
	HostHeader   = "X-Ngfw-Host"
)

// State is what kvguardd tells the front. Without it, nobody gets an answer.
type State struct {
	Secret   string    `json:"secret"`
	Profiles []Profile `json:"profiles"`
	// Names has the person or device behind an address, for the usage screens.
	Names map[string]string `json:"names,omitempty"`
	// Settled says that Fast LLM Proxy knows the profiles.
	Settled bool `json:"settled"`
}

// Profile says from where it counts. The first one that fits decides.
type Profile struct {
	Name   string   `json:"name"`
	Any    bool     `json:"any,omitempty"`
	Ranges []string `json:"ranges,omitempty"`
	// Mask has the kinds of personal data that must not get to a service.
	Mask []string `json:"mask,omitempty"`
	// Models are those that may be asked for on the way to a service. Empty
	// means all.
	Models []string `json:"models,omitempty"`
	// ReplaceKey treats such requests like those that were sent here.
	ReplaceKey bool `json:"replaceKey,omitempty"`
}

// Hash changes with the state.
func (s State) Hash() string {
	b, _ := json.Marshal(s)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// Sign makes the value of one of the headers above from claims.
func Sign(secret string, claims any) string {
	b, _ := json.Marshal(claims)
	text := "v1." + hex.EncodeToString(b)
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(text))
	return text + "." + hex.EncodeToString(h.Sum(nil))
}

type profile struct {
	Profile
	ranges []ipset.Range
}

type state struct {
	State
	hash     string
	profiles []profile
}

// Front answers devices.
type Front struct {
	state atomic.Pointer[state]
	proxy *httputil.ReverseProxy
	// up is where Fast LLM Proxy listens.
	up string
}

type whoKey struct{}

// largest is what a masked request can have. Services take no more either.
const largest = 32 << 20

type who struct {
	secret, profile, name string
	// origin is the service that a request was on its way to, with the key of
	// the program, and models are those it may ask for there.
	origin string
	models []string
}

// New returns a front for Fast LLM Proxy at upstream.
func New(upstream *url.URL) *Front {
	f := &Front{up: upstream.Host}
	f.proxy = &httputil.ReverseProxy{
		FlushInterval: -1, // words must arrive while the model writes them
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			MaxIdleConnsPerHost: 64, IdleConnTimeout: time.Minute, DisableCompression: true,
		},
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstream)
			r.Out.Host = ""
			w := r.In.Context().Value(whoKey{}).(who)
			clean(r.Out.Header, w.origin == "")
			claims := map[string]any{"exp": time.Now().Add(time.Minute).Unix(), "principal": w.profile, "subject": w.name}
			if w.origin != "" {
				claims["origin"] = w.origin
				if len(w.models) > 0 {
					claims["models"] = w.models
				}
			}
			r.Out.Header.Set(CallerHeader, Sign(w.secret, claims))
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() == nil {
				slog.Warn("the gateway does not answer", "error", err)
				refuse(w, http.StatusBadGateway, "api_error", "The AI gateway of the firewall is starting. Try again in a moment")
			}
		},
	}
	return f
}

// clean removes everything with which a client could say who it is to us. With
// keys it also removes what is meant for a service: programs insist on sending
// some key, and the firewall has the real one.
func clean(h http.Header, keys bool) {
	for k := range h {
		l := strings.ToLower(k)
		if strings.HasPrefix(l, "x-fastllm-") || strings.HasPrefix(l, "x-ngfw-") || strings.HasPrefix(l, "x-forwarded-") {
			h.Del(k)
		}
	}
	if !keys {
		return
	}
	for _, k := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "Cookie", "Forwarded", "X-Real-Ip"} {
		h.Del(k)
	}
}

// refuse answers in a way that programs for both kinds of services show.
func refuse(w http.ResponseWriter, code int, kind, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]any{"type": kind, "message": message}})
}

// fromPage reports whether a web page in a browser sent the request. Any page
// that somebody opens could otherwise use the gateway on their account.
func fromPage(r *http.Request) bool {
	o := strings.ToLower(r.Header.Get("Origin"))
	site := r.Header.Get("Sec-Fetch-Site")
	return o == "null" || strings.HasPrefix(o, "http:") || strings.HasPrefix(o, "https:") || site != "" && site != "none"
}

func (f *Front) ServeHTTP(w http.ResponseWriter, r *http.Request) { f.serve(w, r, r.RemoteAddr, "") }

// Taken answers requests that the firewall took from their way to a service.
// One without a service only asks whether that works now.
func (f *Front) Taken() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Header.Get(HostHeader)
		switch s := f.state.Load(); {
		case host != "" && model.AiHost(host):
			f.serve(w, r, net.JoinHostPort(r.Header.Get(SourceHeader), "0"), host)
		case host != "" || s == nil || !s.Settled:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			c, err := (&net.Dialer{Timeout: time.Second}).DialContext(r.Context(), "tcp", f.up)
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = c.Close()
			w.WriteHeader(http.StatusNoContent)
		}
	})
}

// serve answers a request from an address. It was for service, or for us when
// that is empty.
func (f *Front) serve(w http.ResponseWriter, r *http.Request, from, service string) {
	s := f.state.Load()
	if s == nil {
		w.Header().Set("Retry-After", "2")
		refuse(w, http.StatusServiceUnavailable, "api_error", "The AI gateway of the firewall is starting. Try again in a moment")
		return
	}
	a, err := netip.ParseAddrPort(from)
	if err != nil {
		refuse(w, http.StatusForbidden, "permission_error", "The sender is not known")
		return
	}
	addr := a.Addr().Unmap().WithZone("")
	profile, ok := s.find(addr)
	if !ok {
		refuse(w, http.StatusForbidden, "permission_error", "No profile of the AI gateway of the firewall is for you or this device, "+addr.String())
		return
	}
	taken := service != "" && !profile.ReplaceKey // it goes on to where it was going
	// A page with a key of its own does what it would do without us.
	if !taken && fromPage(r) {
		refuse(w, http.StatusForbidden, "permission_error", "Web pages may not use the AI gateway of the firewall")
		return
	}
	// Some services have more in front of the same paths.
	if at := strings.Index(r.URL.Path, "/v1/"); service != "" && !taken && at > 0 {
		r.URL.Path = r.URL.Path[at:]
	}
	// Only plain paths, so that both sides mean the same by them.
	if r.URL.RawPath != "" || strings.TrimSuffix(r.URL.Path, "/") != strings.TrimSuffix(path.Clean(r.URL.Path), "/") || !taken && !strings.HasPrefix(r.URL.Path, "/v1/") {
		refuse(w, http.StatusNotFound, "not_found_error", "This is the AI gateway of the firewall. Programs use addresses below /v1/ here")
		return
	}
	if r.Header.Get("Upgrade") != "" {
		refuse(w, http.StatusNotImplemented, "invalid_request_error", "The AI gateway of the firewall does not support WebSockets")
		return
	}
	if len(profile.Mask) > 0 && !mask(w, r, profile.Mask) {
		return
	}
	who := who{secret: s.Secret, profile: profile.Name, name: s.Names[addr.String()]}
	if taken {
		who.origin, who.models = "https://"+service, profile.Models
	}
	if who.name == "" {
		who.name = addr.String()
	}
	f.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), whoKey{}, who)))
}

// mask replaces personal data in the request. What it can't read it refuses,
// and then returns false.
func mask(w http.ResponseWriter, r *http.Request, kinds []string) bool {
	if r.Body == nil || r.ContentLength == 0 {
		return true
	}
	const about = "This profile of the AI gateway of the firewall removes personal data, "
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e := r.Header.Get("Content-Encoding"); kind != "application/json" || e != "" && e != "identity" {
		refuse(w, http.StatusUnsupportedMediaType, "invalid_request_error", about+"and that only works in JSON that is not compressed")
		return false
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, largest))
	if big := (*http.MaxBytesError)(nil); errors.As(err, &big) {
		refuse(w, http.StatusRequestEntityTooLarge, "request_too_large", about+"and that only works up to 32 MB")
		return false
	}
	if err == nil && len(b) > 0 {
		b, err = Mask(b, kinds)
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, "invalid_request_error", about+"and "+errNotJSON.Error())
		return false
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	r.TransferEncoding = nil
	r.Header.Set("Content-Length", strconv.Itoa(len(b)))
	return true
}

func (s *state) find(a netip.Addr) (Profile, bool) {
	for _, p := range s.profiles {
		if p.Any || ipset.Contains(p.ranges, a) {
			return p.Profile, true
		}
	}
	return Profile{}, false
}

// Set takes over a state.
func (f *Front) Set(s State) error {
	if s.Secret == "" {
		return errors.New("there is no secret")
	}
	next := &state{State: s, hash: s.Hash()}
	for _, p := range s.Profiles {
		x := profile{Profile: p}
		for _, t := range p.Ranges {
			r, err := ipset.Parse(t)
			if err != nil {
				return err
			}
			x.ranges = append(x.ranges, r)
		}
		x.ranges = ipset.Merge(x.ranges)
		next.profiles = append(next.profiles, x)
	}
	f.state.Store(next)
	return nil
}

// Control answers kvguardd: GET tells the hash of the state, PUT replaces it.
func (f *Front) Control() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /state", func(w http.ResponseWriter, _ *http.Request) {
		if s := f.state.Load(); s != nil {
			_, _ = io.WriteString(w, s.hash)
		}
	})
	mux.HandleFunc("PUT /state", func(w http.ResponseWriter, r *http.Request) {
		var s State
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := f.Set(s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
	return mux
}

func local(socket string) (net.Listener, error) {
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return net.Listen("unix", socket)
}

// Run listens for devices and for kvguardd until ctx ends.
func (f *Front) Run(ctx context.Context, listen, socket, takenAt string, ready func()) error {
	control, err := local(socket)
	if err != nil {
		return err
	}
	taken, err := local(takenAt)
	if err != nil {
		return err
	}
	// The proxy that brings requests here is another user. Only the services
	// of the firewall itself can reach this, and all it gives them is what the
	// address they name may do.
	if err := errors.Join(os.Chmod(socket, 0o600), os.Chmod(takenAt, 0o666), os.Chmod(filepath.Dir(takenAt), 0o711)); err != nil { //nolint:gosec
		return err
	}
	devices, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	servers := []*http.Server{
		{Handler: f.Control(), ReadHeaderTimeout: 5 * time.Second},
		// An answer can take many minutes, so only the start has a limit.
		{Handler: f, ReadHeaderTimeout: 20 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10},
		{Handler: f.Taken(), ReadHeaderTimeout: 20 * time.Second, IdleTimeout: 2 * time.Minute},
	}
	stopped := make(chan error, 3)
	go func() { stopped <- servers[0].Serve(control) }()
	go func() { stopped <- servers[1].Serve(devices) }()
	go func() { stopped <- servers[2].Serve(taken) }()
	ready()
	select {
	case err = <-stopped:
	case <-ctx.Done():
		end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = servers[1].Shutdown(end)
		_ = servers[2].Shutdown(end)
		err = nil
	}
	return err
}
