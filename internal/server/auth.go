package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/piwi3910/NG-Firewall/internal/store"
)

const (
	adminUser     = "admin"
	cookieName    = "ngfw_session"
	sessionLength = 12 * time.Hour
	minPassword   = 10
	// After this many failures an address has to wait.
	maxFailures   = 5
	failureWindow = 5 * time.Minute
)

type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

func fail(code int, format string, args ...any) error {
	return &statusError{code, fmt.Sprintf(format, args...)}
}

type user struct {
	Hash []byte `json:"hash"`
}

type session struct {
	user    string
	expires time.Time
}

type failures struct {
	count int
	until time.Time
}

// auth keeps users and sessions. Sessions end when the service restarts.
type auth struct {
	path      string
	mu        sync.Mutex
	users     map[string]user
	sessions  map[[32]byte]session
	failed    map[string]failures
	setupCode string // empty once an administrator exists
	hashing   sync.Mutex
	onBlocked func(addr string) // called when an address has to wait
}

func newAuth(path string) (*auth, error) {
	a := &auth{path: path, users: map[string]user{}, sessions: map[[32]byte]session{}, failed: map[string]failures{}}
	if err := store.ReadJSON(path, &a.users); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading users: %w", err)
	}
	if len(a.users) == 0 {
		a.setupCode = strings.ToLower(rand.Text()[:10])
	}
	return a, nil
}

// code returns the setup code while it is needed.
func (a *auth) code() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.setupCode
}

// blocked refuses addresses with too many failures.
func (a *auth) blocked(addr string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, f := range a.failed {
		if now.After(f.until) {
			delete(a.failed, k)
		}
	}
	if a.failed[addr].count >= maxFailures {
		return fail(http.StatusTooManyRequests, "Too many failed attempts. Try again in a few minutes")
	}
	return nil
}

func (a *auth) failure(addr string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f := a.failed[addr]
	a.failed[addr] = failures{f.count + 1, time.Now().Add(failureWindow)}
	if f.count+1 == maxFailures && a.onBlocked != nil {
		a.onBlocked(addr)
	}
}

func (a *auth) setPassword(name, password string) error {
	if len(password) < minPassword {
		return fail(http.StatusUnprocessableEntity, "Use at least %d characters", minPassword)
	}
	if len(password) > 72 {
		return fail(http.StatusUnprocessableEntity, "Use at most 72 characters")
	}
	a.hashing.Lock()
	h, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	a.hashing.Unlock()
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old, had := a.users[name]
	a.users[name] = user{h}
	if err := store.WriteJSON(a.path, a.users); err != nil {
		if had {
			a.users[name] = old
		} else {
			delete(a.users, name)
		}
		return err
	}
	a.setupCode = ""
	return nil
}

func (a *auth) setup(addr, code, password string) error {
	if err := a.blocked(addr); err != nil {
		return err
	}
	want := a.code()
	if want == "" {
		return fail(http.StatusConflict, "Setup is already complete. Sign in instead")
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(code))), []byte(want)) != 1 {
		a.failure(addr)
		return fail(http.StatusForbidden, "The setup code is not correct. The console of the firewall shows it")
	}
	return a.setPassword(adminUser, password)
}

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("no such user"), 12)

func (a *auth) check(addr, name, password string) error {
	if err := a.blocked(addr); err != nil {
		return err
	}
	a.mu.Lock()
	u, ok := a.users[name]
	a.mu.Unlock()
	hash := u.Hash
	if !ok {
		hash = dummyHash // unknown names take as long as known ones
	}
	a.hashing.Lock()
	err := bcrypt.CompareHashAndPassword(hash, []byte(password))
	a.hashing.Unlock()
	if err != nil || !ok {
		a.failure(addr)
		return fail(http.StatusUnauthorized, "The user name or password is not correct")
	}
	return nil
}

func (a *auth) open(name string) (token string, expires time.Time) {
	token, expires = rand.Text()+rand.Text(), time.Now().Add(sessionLength)
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, s := range a.sessions {
		if time.Now().After(s.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[sha256.Sum256([]byte(token))] = session{name, expires}
	return token, expires
}

func (a *auth) lookup(token string) (session, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[sha256.Sum256([]byte(token))]
	return s, ok && time.Now().Before(s.expires)
}

func (a *auth) close(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, sha256.Sum256([]byte(token)))
}

// closeOthers ends all sessions of name except the one with token.
func (a *auth) closeOthers(name, token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	keep := sha256.Sum256([]byte(token))
	for k, s := range a.sessions {
		if s.user == name && k != keep {
			delete(a.sessions, k)
		}
	}
}

// caller says who sent a request.
type caller struct {
	user    string
	token   string
	expires time.Time
	addr    string
}

type callerKey struct{}

func from(ctx context.Context) caller {
	c, _ := ctx.Value(callerKey{}).(caller)
	return c
}

func tokenOf(r *http.Request) string {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return t
	}
	if c, err := r.Cookie(cookieName); err == nil {
		return c.Value
	}
	return ""
}

func open(r *http.Request) bool {
	return r.URL.Path == "/api/v1/setup" || (r.URL.Path == "/api/v1/session" && r.Method == http.MethodPost)
}

// authenticate lets signed-in users through. Requests on the local socket come
// from root, because only root can open it.
func (s *Server) authenticate(local bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		c := caller{addr: host}
		if local {
			c.user = "root"
		} else if t := tokenOf(r); t != "" {
			if sess, ok := s.auth.lookup(t); ok {
				c.user, c.token, c.expires = sess.user, t, sess.expires
			}
		}
		if c.user == "" && !open(r) {
			writeError(w, fail(http.StatusUnauthorized, "Sign in first"))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	})
}
