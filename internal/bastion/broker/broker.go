// Package broker is the side of the SSH bastion that runs in the control
// service. It signs users in, decides which servers they may use, keeps the
// keys, and writes the audit record.
package broker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	osuser "os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/audit"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// account is the system user that the bastion runs as.
	account = "kvguard-bastion"
	// silence is how long the bastion can be quiet before it counts as down.
	silence = 20 * time.Second
	// ticketLife is how long a ticket works that the bastion does not mention.
	ticketLife = 2 * time.Minute
)

// ErrNotFound is returned for a session, key or recording that is not there.
var ErrNotFound = errors.New("there is no such entry")

type hostKey struct {
	Address string `json:"address"` // of the server when the key was seen
	Key     string `json:"key"`
}

// state is kept in a file, readable only by root.
type state struct {
	HostKey   []byte `json:"hostKey"`   // identifies the bastion to users
	ClientKey []byte `json:"clientKey"` // identifies the bastion to servers
	// Authority signs the certificates that identify users to servers.
	Authority []byte             `json:"authority,omitempty"`
	Known     map[string]hostKey `json:"known"` // by server
}

type ticket struct {
	// server is set for a ticket of the SSL VPN portal, which is only for that one.
	server string
	login  auth.Login
	addr   string
	seen   time.Time
}

type lastReport struct {
	sessions []bastion.Session
	at       time.Time
}

// Broker answers the bastion on a socket of its own.
type Broker struct {
	path, socket, recordings string

	// MayReach asks the policies whether a user can reach an address. Set it before
	// the engine starts.
	MayReach func(user string, groups []string, from netip.Addr, to netip.AddrPort) (bool, error)

	config func() model.Config
	auth   *auth.Auth
	audit  *audit.Log

	mu      sync.Mutex
	server  *http.Server
	state   state
	tickets map[string]*ticket
	reports [2]lastReport     // of the bastion, and of the portal
	ending  map[string]string // sessions to end, and why
	waiting map[string]*request
	granted map[grant]time.Time // until when
	codes   map[string]*browser // users who sign in with a browser, by their ID
	wrong   map[string]wrongCodes
	joined  map[[2]string]bool // sessions and the administrators who type there

	typed [2]chan typed // for the bastion, and for the portal
}

// New makes a broker that keeps its keys in stateDir, listens in runDir and
// finds the recordings of the bastion in recordings.
func New(stateDir, runDir, recordings string) *Broker {
	return &Broker{
		path: filepath.Join(stateDir, "bastion.json"), socket: filepath.Join(runDir, "bastion.sock"), recordings: recordings,
		tickets: map[string]*ticket{}, ending: map[string]string{},
		waiting: map[string]*request{}, granted: map[grant]time.Time{}, joined: map[[2]string]bool{}, codes: map[string]*browser{}, wrong: map[string]wrongCodes{},
		typed: [2]chan typed{make(chan typed, 256), make(chan typed, 256)},
	}
}

// Use says who knows the users. Call it before the engine starts.
func (b *Broker) Use(config func() model.Config, a *auth.Auth, l *audit.Log) {
	b.config, b.auth, b.audit = config, a, l
}

// Prepare is part of engine.Follower.
func (b *Broker) Prepare(model.Config) error { return nil }

// Renamed keeps the key of a server that gets another name.
func (b *Broker) Renamed(entries []model.Renamed) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state.Known == nil {
		_ = store.ReadJSON(b.path, &b.state) // the bastion is off
	}
	if model.Move(b.state.Known, "sshServers", entries) {
		if err := store.WriteJSON(b.path, b.state); err != nil {
			slog.Error("remembering the keys of SSH servers", "error", err)
		}
	}
}

// Running starts or stops listening. It is part of engine.Follower.
func (b *Broker) Running(c model.Config) {
	_, on := model.Bastion(c)
	on = on || len(model.PortalSSH(c)) > 0
	b.mu.Lock()
	defer b.mu.Unlock()
	if on == (b.server != nil) {
		return
	}
	if !on {
		_ = b.server.Close()
		b.server, b.reports = nil, [2]lastReport{}
		clear(b.tickets)
		clear(b.waiting)
		clear(b.codes)
		return
	}
	if err := b.listen(); err != nil {
		slog.Error("the SSH bastion cannot work", "error", err)
	}
}

// Reload reads the keys again, after they came from another member of a
// cluster. It reports whether the bastion must start again to use them.
func (b *Broker) Reload() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	var s state
	if b.state.HostKey == nil {
		return false // read when the bastion starts
	}
	if err := store.ReadJSON(b.path, &s); err != nil {
		slog.Error("the keys of the SSH bastion are not readable", "error", err)
		return false
	}
	if s.Known == nil {
		s.Known = map[string]hostKey{}
	}
	changed := !bytes.Equal(s.HostKey, b.state.HostKey)
	b.state = s
	return changed && b.server != nil
}

func newKey() ([]byte, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	p, err := ssh.MarshalPrivateKey(key, "Kuvryn Guard")
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(p), nil
}

func (b *Broker) listen() error {
	if b.state.HostKey == nil {
		var s state
		if err := store.ReadJSON(b.path, &s); errors.Is(err, fs.ErrNotExist) {
			var err1, err2 error
			s.HostKey, err1 = newKey()
			s.ClientKey, err2 = newKey()
			if err := errors.Join(err1, err2); err != nil {
				return err
			} // it is stored below
		} else if err != nil {
			return err
		}
		if s.Known == nil {
			s.Known = map[string]hostKey{}
		}
		if s.Authority == nil { // the state is from a version without it
			var err error
			if s.Authority, err = newKey(); err == nil {
				err = store.WriteJSON(b.path, s)
			}
			if err != nil {
				return err
			}
		}
		b.state = s
	}
	mux := http.NewServeMux()
	Handle(mux, "/settings", b.settings)
	Handle(mux, "/login", b.login)
	Handle(mux, "/browser", b.browser)
	Handle(mux, "/servers", b.servers)
	Handle(mux, "/connect", b.connect)
	Handle(mux, "/host-key", b.hostKey)
	Handle(mux, "/report", b.report)
	handle(mux, "/typed", b.typing)
	var err error
	b.server, err = Serve(b.socket, mux)
	return err
}

// Serve listens on a socket that only root and the system user of the bastion can
// open. The SSL VPN portal runs as the same user.
func Serve(socket string, h http.Handler) (*http.Server, error) {
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", socket)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if u, err := osuser.Lookup(account); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		if err := os.Chown(socket, uid, -1); err != nil {
			return nil, errors.Join(err, l.Close())
		}
	}
	s := &http.Server{Handler: http.MaxBytesHandler(h, 4<<20), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.Serve(l) }()
	return s, nil
}

// Handle answers the questions of a bastion.Client at path. An error that is no
// *bastion.Refusal stays in the log.
func Handle[Q, A any](mux *http.ServeMux, path string, f func(Q) (A, error)) {
	handle(mux, path, func(_ context.Context, q Q) (A, error) { return f(q) })
}

// handle is for a question whose answer can take long. The context ends when the
// service does not wait any more.
func handle[Q, A any](mux *http.ServeMux, path string, f func(context.Context, Q) (A, error)) {
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		var q Q
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body) // only then the server sees who leaves
		a, err := f(r.Context(), q)
		w.Header().Set("Content-Type", "application/json")
		var no *bastion.Refusal
		if errors.As(err, &no) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(no)
			return
		} else if err != nil {
			slog.Error("a question of a service got no answer", "question", path, "error", err)
			http.Error(w, "failed", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(a)
	})
}

func refuse(format string, args ...any) error {
	return &bastion.Refusal{Message: fmt.Sprintf(format, args...)}
}

func (b *Broker) settings(struct{}) (bastion.Settings, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bastion.Settings{HostKey: b.state.HostKey}, nil
}

// ---- users ----

func (b *Broker) record(user, addr, action, detail string, err error) {
	e := api.AuditEntry{User: user, Action: action, Ok: err == nil}
	if err != nil {
		detail = strings.TrimPrefix(detail+": "+err.Error(), ": ")
	}
	if addr != "" {
		e.Address = &addr
	}
	if detail != "" {
		e.Detail = &detail
	}
	b.audit.Add(e)
}

var errSecondFactor = errors.New("this firewall asks for a second factor. Set yours up in the web interface first")

func (b *Broker) login(q bastion.Login) (bastion.Welcome, error) {
	var l auth.Login
	var err error
	method := "password"
	if q.Key != nil {
		method = "key"
		key, perr := ssh.ParsePublicKey(q.Key)
		if perr != nil {
			return bastion.Welcome{}, nil
		}
		l, err = b.auth.CheckKey(q.Address, q.User, key, q.Code)
		if !q.Proven {
			// Keys that the user did not use are not worth a line in the record.
			if err != nil && !errors.Is(err, auth.ErrCodeNeeded) {
				return bastion.Welcome{Refused: "no"}, nil
			}
			return bastion.Welcome{}, nil
		}
	} else {
		l, err = b.auth.Check(q.Address, q.User, q.Password, q.Code)
	}
	if errors.Is(err, auth.ErrCodeNeeded) {
		return bastion.Welcome{CodeNeeded: true}, nil
	}
	c := b.config()
	name := l.User
	u, known := model.User(c, name)
	if err == nil && l.Provider == "" && model.Bool(c.SignIn.RequireTwoFactor) && model.Str(u.Password) != "" && model.Str(u.TwoFactor) == "" {
		err = errSecondFactor
	}
	if err == nil && !model.MayUse(c, name, l.Groups, api.AccessBastion) {
		err = errors.New("you may not use the SSH bastion. Ask an administrator of the firewall")
	}
	if err != nil && !known {
		// An unknown name can be a password typed in the wrong place.
		name = "unknown"
	}
	b.record(name, q.Address, "Sign in to the SSH bastion", method, err)
	if errors.Is(err, auth.ErrWrong) {
		return bastion.Welcome{}, nil
	} else if err != nil {
		return bastion.Welcome{Refused: err.Error()}, nil
	}
	return bastion.Welcome{Ticket: b.issue(ticket{login: l, addr: q.Address}), User: l.User, Groups: l.Groups}, nil
}

func (b *Broker) issue(t ticket) string {
	id := rand.Text()
	t.seen = time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tickets[id] = &t
	return id
}

// Admit gives a ticket for one server to somebody who signed in on the SSL VPN
// portal at addr. Opening the server still asks whether they may.
func (b *Broker) Admit(l auth.Login, addr, server string) bastion.Welcome {
	return bastion.Welcome{Ticket: b.issue(ticket{login: l, addr: addr, server: server}), User: l.User, Groups: l.Groups}
}

func (b *Broker) visitor(id string) (ticket, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.tickets[id]
	if t == nil {
		return ticket{}, refuse("your sign-in has ended. Connect again")
	}
	return *t, nil
}

// entitled reports whether a user can use a server, at some time.
func entitled(c model.Config, s api.SshServer, user string, groups []string) bool {
	if model.Bool(s.Disabled) {
		return false
	}
	if u, ok := model.User(c, user); ok && model.Off(u) {
		return false
	}
	return identity.Matches(c, model.List(s.Users), user, groups)
}

// inTime reports whether the time ranges of a server hold now.
func inTime(c model.Config, s api.SshServer) bool { return model.Holds(c, s.During, time.Now()) }

// MayOnPortal reports whether a user can use a server on the SSL VPN portal now.
func MayOnPortal(c model.Config, server, user string, groups []string) bool {
	return model.MayUse(c, user, groups, api.AccessPortal) && slices.ContainsFunc(model.PortalSSH(c), func(s api.SshServer) bool {
		return s.Name == server && inTime(c, s) && entitled(c, s, user, groups)
	})
}

// entitled reports whether the holder of a ticket can use a server, at some time.
func (t ticket) entitled(c model.Config, s api.SshServer) bool {
	way := api.AccessBastion
	if t.server != "" {
		if way = api.AccessPortal; s.Name != t.server || !model.Bool(s.Portal) {
			return false
		}
		if _, on := model.Portal(c); !on {
			return false
		}
	}
	return model.MayUse(c, t.login.User, t.login.Groups, way) && entitled(c, s, t.login.User, t.login.Groups)
}

// may reports whether the holder of a ticket can use a server now.
func (t ticket) may(c model.Config, s api.SshServer) bool { return t.entitled(c, s) && inTime(c, s) }

func (b *Broker) servers(q bastion.Visitor) ([]bastion.Choice, error) {
	t, err := b.visitor(q.Ticket)
	if err != nil {
		return nil, err
	}
	c := b.config()
	out := []bastion.Choice{}
	for _, s := range model.SSHServers(c) {
		if t.may(c, s) {
			out = append(out, bastion.Choice{Name: s.Name, Description: model.Str(s.Description)})
		}
	}
	return out, nil
}

// ---- servers ----

func address(s api.SshServer) string {
	port := 22
	if s.Port != nil {
		port = *s.Port
	}
	return net.JoinHostPort(s.Address, strconv.Itoa(port))
}

// find looks a server up by name, or for a tunnel also by address.
func find(c model.Config, q bastion.Connect) (api.SshServer, bool) {
	for _, s := range model.SSHServers(c) {
		if s.Name == q.Server && (q.Kind != api.SshSessionKindTunnel || q.Port == 22) {
			return s, true
		}
	}
	if q.Kind == api.SshSessionKindTunnel {
		for _, s := range model.SSHServers(c) {
			if net.JoinHostPort(q.Server, strconv.Itoa(q.Port)) == address(s) || s.Name == q.Server && model.Int(s.Port) == q.Port {
				return s, true
			}
		}
	}
	return api.SshServer{}, false
}

// onPortal reports whether the SSL VPN portal has this kind of session with a server.
func onPortal(s api.SshServer, kind api.SshSessionKind) bool {
	return kind == api.SshSessionKindShell || kind == api.SshSessionKindFiles && model.Bool(s.PortalFiles)
}

func (b *Broker) connect(q bastion.Connect) (bastion.Target, error) {
	none := bastion.Target{}
	t, err := b.visitor(q.Ticket)
	if err != nil {
		return none, err
	}
	c := b.config()
	s, ok := find(c, q)
	name := s.Name
	if !ok {
		name = bastion.Clean(q.Server)
	}
	// The same answer for both, so that nobody can find out what exists.
	if ok && t.entitled(c, s) && !inTime(c, s) {
		err = refuse("the server %s is not open to you at this time", s.Name)
	} else if !ok || !t.may(c, s) || t.server != "" && !onPortal(s, q.Kind) {
		err = refuse("there is no server %s for you here", strconv.Quote(q.Server))
	} else if q.Kind == api.SshSessionKindTunnel && !model.Bool(s.Tunnel) {
		err = refuse("the server %s cannot be reached with ssh -J. Use %s+%s in front of the address of the firewall", s.Name, t.login.User, s.Name)
	}
	detail := name + ", " + string(q.Kind)
	if q.Command != "" {
		detail += ": " + bastion.Clean(q.Command)
	}
	if t.server != "" {
		detail += ", on the SSL VPN portal"
	}
	to := address(s)
	if err == nil && model.Bool(s.FollowPolicies) {
		to, err = b.allowed(t.login, t.addr, s)
	}
	var until *time.Time
	if err == nil && model.Bool(s.Approval) {
		var id string
		if id, until, err = b.approved(q, t, s); id != "" {
			if q.Request == "" {
				b.record(t.login.User, t.addr, "Ask for an SSH session", detail, nil)
			}
			return bastion.Target{Waiting: id}, nil
		}
		detail += ", with approval"
	}
	b.record(t.login.User, t.addr, "Open an SSH session", detail, err)
	if err != nil {
		return none, err
	}
	out := bastion.Target{Server: s.Name, Address: to, Record: model.Bool(s.Record), Until: until}
	if q.Kind == api.SshSessionKindTunnel {
		return out, nil
	}
	if out.Login = model.Str(s.Login); out.Login == "" {
		out.Login = t.login.User
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if model.Bool(s.Certificate) {
		if out.Key, out.Certificate, err = certificate(b.state.Authority, t.login.User, out.Login); err != nil {
			return none, err
		}
	} else if out.Password = model.Str(s.Password); out.Password == "" {
		out.Key = b.state.ClientKey
	}
	if k := model.PublicKey(b.known(s)); k != nil {
		out.KeyType = k.Type()
	}
	return out, nil
}

// known returns the key that a server must have, or nothing if any will do.
func (b *Broker) known(s api.SshServer) string {
	if k := model.Str(s.HostKey); k != "" {
		return k
	}
	// A server at another address is another server.
	if k := b.state.Known[s.Name]; k.Address == address(s) {
		return k.Key
	}
	return ""
}

func (b *Broker) hostKey(q bastion.HostKey) (struct{}, error) {
	none := struct{}{}
	t, err := b.visitor(q.Ticket)
	if err != nil {
		return none, err
	}
	key, err := ssh.ParsePublicKey(q.Key)
	if err != nil {
		return none, refuse("the server has no valid key")
	}
	c := b.config()
	i := slices.IndexFunc(model.SSHServers(c), func(s api.SshServer) bool { return s.Name == q.Server })
	if i < 0 || !t.may(c, model.SSHServers(c)[i]) {
		return none, refuse("there is no such server")
	}
	s := model.SSHServers(c)[i]
	b.mu.Lock()
	defer b.mu.Unlock()
	want := b.known(s)
	if want == "" {
		for n := range b.state.Known {
			if !slices.ContainsFunc(model.SSHServers(c), func(s api.SshServer) bool { return s.Name == n }) {
				delete(b.state.Known, n)
			}
		}
		b.state.Known[s.Name] = hostKey{address(s), line(key)}
		return none, store.WriteJSON(b.path, b.state)
	}
	if k := model.PublicKey(want); k != nil && string(k.Marshal()) == string(key.Marshal()) {
		return none, nil
	}
	go events.Publish("ssh-host-key", s.Name, fmt.Sprintf("The SSH server %s shows another key than before (%s), so the bastion does not connect. If it was installed again, forget the old key. Otherwise somebody may be in between.", s.Name, ssh.FingerprintSHA256(key)))
	return none, refuse("the server %s shows another key than before, so the bastion does not connect. Ask an administrator of the firewall", s.Name)
}

func line(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

// ---- sessions ----

func (b *Broker) report(q bastion.Report) (bastion.Orders, error) {
	c := b.config()
	set, _ := model.Bastion(c)
	now := time.Now()
	b.mu.Lock()
	last := &b.reports[0]
	if q.Portal {
		last = &b.reports[1]
	}
	var gone []bastion.Session
	for _, s := range last.sessions {
		if !slices.ContainsFunc(q.Sessions, func(n bastion.Session) bool { return n.Id == s.Id }) {
			gone = append(gone, s)
			b.left(s.Id)
		}
	}
	last.sessions, last.at = q.Sessions, now
	for _, id := range q.Tickets {
		if t := b.tickets[id]; t != nil {
			t.seen = now
		}
	}
	for id, t := range b.tickets {
		if now.Sub(t.seen) > ticketLife {
			delete(b.tickets, id)
		}
	}
	o := bastion.Orders{IdleMinutes: *set.IdleMinutes, End: map[string]string{}}
	for _, s := range q.Sessions {
		if why, ok := b.ending[s.Id]; ok {
			o.End[s.Id] = why
			delete(b.ending, s.Id)
		}
	}
	b.mu.Unlock()
	for _, x := range q.Sessions {
		i := slices.IndexFunc(model.SSHServers(c), func(s api.SshServer) bool { return s.Name == x.Server })
		t := ticket{login: auth.Login{User: x.User, Groups: x.Groups}}
		if q.Portal {
			t.server = x.Server
		}
		if i < 0 || !t.may(c, model.SSHServers(c)[i]) {
			o.End[x.Id] = "You may no longer use this server"
			if i >= 0 && t.entitled(c, model.SSHServers(c)[i]) {
				o.End[x.Id] = "The time for this server is over"
			}
		}
	}
	for _, s := range gone {
		b.record(s.User, s.Address, "End an SSH session", fmt.Sprintf("%s, after %s", s.Server, now.Sub(s.Started).Round(time.Second)), nil)
	}
	return o, nil
}

// Status describes the bastion.
func (b *Broker) Status() api.BastionStatus {
	c := b.config()
	b.mu.Lock()
	defer b.mu.Unlock()
	_, on := model.Bastion(c)
	out := api.BastionStatus{Enabled: on, Running: on && time.Since(b.reports[0].at) < silence, Sessions: []api.SshSession{}, HostKeys: []api.SshHostKey{}}
	if b.server == nil {
		return out
	}
	// The keys also count for servers on the SSL VPN portal.
	if k, err := ssh.ParsePrivateKey(b.state.ClientKey); err == nil {
		out.PublicKey = model.Ptr(line(k.PublicKey()) + " kvguard-bastion")
	}
	if k, err := ssh.ParsePrivateKey(b.state.HostKey); err == nil {
		out.Fingerprint = model.Ptr(ssh.FingerprintSHA256(k.PublicKey()))
	}
	if k, err := ssh.ParsePrivateKey(b.state.Authority); err == nil {
		out.Authority = model.Ptr(line(k.PublicKey()) + " kvguard-authority")
	}
	out.Requests = b.requests()
	for i, r := range b.reports {
		for _, s := range r.sessions {
			if time.Since(r.at) < silence {
				if i == 1 {
					s.Portal = model.Ptr(true)
				}
				out.Sessions = append(out.Sessions, s.SshSession)
			}
		}
	}
	slices.SortFunc(out.Sessions, func(x, y api.SshSession) int { return x.Started.Compare(y.Started) })
	for _, s := range model.SSHServers(c) {
		if model.Str(s.HostKey) != "" {
			continue
		}
		if k := model.PublicKey(b.known(s)); k != nil {
			out.HostKeys = append(out.HostKeys, api.SshHostKey{Server: s.Name, Address: address(s), Key: line(k), Fingerprint: ssh.FingerprintSHA256(k)})
		}
	}
	return out
}

// End ends a session at the next report.
func (b *Broker) End(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !slices.ContainsFunc(append(slices.Clone(b.reports[0].sessions), b.reports[1].sessions...), func(s bastion.Session) bool { return s.Id == id }) {
		return ErrNotFound
	}
	b.ending[id] = "An administrator ended this session"
	return nil
}

// Forget drops the remembered key of a server.
func (b *Broker) Forget(server string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.state.Known[server]; !ok {
		return ErrNotFound
	}
	delete(b.state.Known, server)
	return store.WriteJSON(b.path, b.state)
}

// ---- recordings ----

// The bastion owns the directory of the recordings and is not trusted, so all
// access goes through an os.Root, and only to plain files.

const maxListed = 500

// Recordings lists the newest recordings.
func (b *Broker) Recordings() ([]api.SshRecording, error) {
	out := []api.SshRecording{}
	root, err := os.OpenRoot(b.recordings)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	defer root.Close()
	files, err := newest(root)
	if err != nil {
		return nil, err
	}
	for _, i := range files[:min(len(files), maxListed)] {
		if r, err := describe(root, i); err == nil {
			out = append(out, r)
		}
	}
	slices.SortStableFunc(out, func(x, y api.SshRecording) int { return y.Started.Compare(x.Started) })
	return out, nil
}

func newest(root *os.Root) ([]fs.FileInfo, error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	all, err := d.Readdir(-1)
	all = slices.DeleteFunc(all, func(i fs.FileInfo) bool {
		return !i.Mode().IsRegular() || !strings.HasSuffix(i.Name(), bastion.Extension)
	})
	slices.SortFunc(all, func(x, y fs.FileInfo) int { return y.ModTime().Compare(x.ModTime()) })
	return all, err
}

// plain opens a file, and refuses what is not a plain one.
func plain(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	i, err := f.Stat()
	if err == nil && !i.Mode().IsRegular() {
		err = ErrNotFound
	}
	if err != nil {
		return nil, nil, errors.Join(err, f.Close())
	}
	return f, i, nil
}

func describe(root *os.Root, i fs.FileInfo) (api.SshRecording, error) {
	f, i, err := plain(root, i.Name())
	if err != nil {
		return api.SshRecording{}, err
	}
	defer f.Close()
	var h bastion.Header
	if err := json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&h); err != nil {
		return api.SshRecording{}, err
	}
	s := h.Session
	r := api.SshRecording{
		Id: strings.TrimSuffix(i.Name(), bastion.Extension), User: bastion.Clean(s.User), Address: bastion.Clean(s.Address), Server: bastion.Clean(s.Server),
		Started: s.Started, Seconds: max(0, int(i.ModTime().Sub(s.Started).Seconds())), Size: i.Size(),
	}
	if s.Command != nil {
		r.Command = model.Ptr(bastion.Clean(*s.Command))
	}
	return r, nil
}

// open opens a recording.
func (b *Broker) open(id string) (*os.File, error) {
	root, err := os.OpenRoot(b.recordings)
	if err != nil {
		return nil, ErrNotFound
	}
	defer root.Close()
	if strings.ContainsAny(id, "/.") {
		return nil, ErrNotFound
	}
	f, _, err := plain(root, id+bastion.Extension)
	if err != nil {
		return nil, ErrNotFound
	}
	return f, nil
}

// Recording opens a recording and says how large it is.
func (b *Broker) Recording(id string) (io.ReadCloser, int64, error) {
	f, err := b.open(id)
	if err != nil {
		return nil, 0, err
	}
	i, err := f.Stat()
	if err != nil {
		return nil, 0, errors.Join(err, f.Close())
	}
	// A session that goes on writes more than this.
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(f, i.Size()), f}, i.Size(), nil
}

// Tidy removes old recordings now and then until ctx ends, also while the
// bastion is off.
func (b *Broker) Tidy(ctx context.Context) {
	for {
		set, _ := model.Bastion(b.config())
		if err := b.prune(time.Now().AddDate(0, 0, -*set.RecordingDays)); err != nil {
			slog.Warn("cannot remove old recordings", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func (b *Broker) prune(before time.Time) error {
	root, err := os.OpenRoot(b.recordings)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer root.Close()
	files, err := newest(root)
	for _, i := range files {
		if i.ModTime().Before(before) {
			err = errors.Join(err, root.Remove(i.Name()))
		}
	}
	return err
}
