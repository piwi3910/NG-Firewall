// Package console lets the users of the firewall sign in on the machine itself
// and with SSH. They get the command line of the firewall. Only root, who is no
// user of the firewall, gets a shell of Linux.
//
// Linux learns about the users from records in /run/userdb, which systemd reads.
// Each has a number of its own, so the kernel tells who is at the other end of
// the socket, and nothing that runs for one user can act for another.
package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/auth"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	// Socket is in the directory of the local sockets. Everybody can open it.
	Socket = "console.sock"
	// Shell is what users get.
	Shell = "/usr/lib/kvguard/kvguard-shell"
	// AddressHeader says where a user comes from. It is only for the record.
	AddressHeader = "Ngfw-Address"
	// Local is the address of somebody who sits at the machine.
	Local = "console"

	recordDir = "/run/userdb"
	group     = "kvguard-cli"
	// The numbers of the users. packaging/files/harden has them too.
	firstID, lastID = 50000, 59999
	// A command line that starts later has to show the password again.
	grace = time.Minute
)

// nameRE is what systemd takes as the name of a Linux user.
var nameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,30}$`)

type proven struct {
	login auth.Login
	until time.Time
}

// Manager keeps the records and answers on the socket.
type Manager struct {
	root, run string
	enabled   bool
	auth      *auth.Auth

	mu     sync.Mutex
	ids    map[string]int // all since the machine started, so none is used twice
	users  map[string]bool
	proven map[string]proven
}

// New makes a manager. Records go below root, and the socket into run.
func New(root, run string, enabled bool) *Manager {
	return &Manager{root: root, run: run, enabled: enabled, users: map[string]bool{}, proven: map[string]proven{}}
}

func (m *Manager) idsFile() string { return filepath.Join(m.run, "console-users.json") }

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower. It brings the records in line with the
// users who may do something on the firewall.
func (m *Manager) Running(c model.Config) {
	if !m.enabled {
		return
	}
	if err := m.follow(c); err != nil {
		slog.Error("users cannot sign in on the console and with SSH", "error", err)
	}
}

func (m *Manager) follow(c model.Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ids == nil {
		ids := map[string]int{}
		if err := store.ReadJSON(m.idsFile(), &ids); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		m.ids = ids
	}
	dir := m.root + recordDir
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // every program may ask who a user is
		return err
	}
	if err := os.MkdirAll(m.run, 0o755); err != nil { //nolint:gosec // the socket is for everybody
		return err
	}
	now := map[string]bool{}
	for _, u := range c.Users {
		if may(c, u) && nameRE.MatchString(u.Name) && !system(u.Name) {
			now[u.Name] = true
		}
	}
	// First, so that a number is never given twice.
	next := firstID + len(m.ids)
	for name := range now {
		if m.ids[name] == 0 {
			if next > lastID {
				return errors.New("too many users since the start of the machine")
			}
			m.ids[name] = next
			next++
		}
	}
	if err := store.WriteJSON(m.idsFile(), m.ids); err != nil {
		return err
	}
	var errs []error
	for name, id := range m.ids {
		file, byID := filepath.Join(dir, name+".user"), filepath.Join(dir, strconv.Itoa(id)+".user")
		if !now[name] {
			for _, f := range []string{file, byID} {
				if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
					errs = append(errs, err)
				}
			}
			continue
		}
		b, err := json.Marshal(record(name, id))
		if err == nil {
			err = store.Write(file, b, 0o644)
		}
		if err == nil {
			if err = os.Symlink(name+".user", byID); errors.Is(err, fs.ErrExist) {
				err = nil
			}
		}
		errs = append(errs, err)
	}
	m.users = now
	return errors.Join(errs...)
}

// may says whether a user can do anything with the command line.
func may(c model.Config, u api.User) bool {
	return !model.Off(u) && model.UserRights(c, u.Name, model.GroupsOf(c, u.Name))&(model.Read|model.Operate|model.Manage) != 0
}

// system says whether Linux has a user with this name for itself, such as
// root. That one is never a user of the firewall.
func system(name string) bool {
	_, err := osuser.Lookup(name)
	return err == nil
}

func record(name string, id int) map[string]any {
	gid := 65534
	if g, err := osuser.LookupGroup(group); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			gid = n
		}
	}
	return map[string]any{"userName": name, "uid": id, "gid": gid, "realName": "User of Kuvryn Guard", "homeDirectory": "/", "shell": Shell, "disposition": "regular"}
}

// Password says whether a user can sign in with a password. The code of the
// second factor is not part of it: the command line asks for it.
func (m *Manager) password(q Question) error {
	if !m.known(q.User) {
		// Takes as long as for a user who exists.
		_, _ = m.auth.Check(q.Address, "", q.Password, "")
		return auth.ErrWrong
	}
	l, err := m.auth.Check(q.Address, q.User, q.Password, "")
	if err != nil && !errors.Is(err, auth.ErrCodeNeeded) {
		return err
	}
	if l.User != q.User {
		return auth.ErrWrong
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.proven[q.User] = proven{l, time.Now().Add(grace)}
	return nil
}

// known asks the running configuration too, because the time of a user can end
// before the records follow.
func (m *Manager) known(name string) bool {
	m.mu.Lock()
	ok := m.users[name]
	m.mu.Unlock()
	if !ok {
		return false
	}
	c := m.auth.View()
	u, found := model.User(c, name)
	return found && may(c, u)
}

// Login is for the command line of a user that Linux let in. What an outside
// service said about the user is kept for a moment.
func (m *Manager) login(name, addr, code string) (auth.Login, error) {
	m.mu.Lock()
	p, ok := m.proven[name]
	m.mu.Unlock()
	l := auth.Login{User: name}
	if ok && time.Now().Before(p.until) {
		l = p.login
	}
	if err := m.auth.CheckSecond(addr, name, code); err != nil {
		return l, err
	}
	m.mu.Lock()
	delete(m.proven, name)
	m.mu.Unlock()
	return l, nil
}

// Question is what kvguard-login asks for sshd and login.
type Question struct {
	User     string `json:"user"`
	Address  string `json:"address"`
	Password string `json:"password,omitempty"`
}

type peerKey struct{}

// Peer is a user at the other end of the socket.
type Peer struct {
	Name    string
	Address string
	m       *Manager
}

// From returns the user who sent a request over the socket.
func From(ctx context.Context) *Peer {
	p, _ := ctx.Value(peerKey{}).(*Peer)
	return p
}

// Login finishes signing in. Linux checked the password or key before.
func (p *Peer) Login(code string) (auth.Login, error) { return p.m.login(p.Name, p.Address, code) }

type idKey struct{}

// peerID asks the kernel who opened the other end.
func peerID(ctx context.Context, c net.Conn) context.Context {
	id := -1
	if u, ok := c.(*net.UnixConn); ok {
		if raw, err := u.SyscallConn(); err == nil {
			_ = raw.Control(func(fd uintptr) {
				if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
					id = int(cred.Uid)
				}
			})
		}
	}
	return context.WithValue(ctx, idKey{}, id)
}

func (m *Manager) byID(id int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range m.users {
		if m.ids[name] == id {
			return name
		}
	}
	return ""
}

// Handler answers users with next, and root for the programs that let them in.
func (m *Manager) handler(next http.Handler) http.Handler {
	mux := http.NewServeMux()
	ask := func(path string, f func(w http.ResponseWriter, q Question)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			var q Question
			if r.Context().Value(idKey{}) != 0 {
				http.Error(w, "only for root", http.StatusForbidden)
			} else if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				http.Error(w, "not a question", http.StatusBadRequest)
			} else {
				q.Address = address(q.Address)
				f(w, q)
			}
		})
	}
	ask("/password", func(w http.ResponseWriter, q Question) {
		if err := m.password(q); err != nil {
			slog.Warn("sign-in on the console or with SSH refused", "address", q.Address, "reason", err)
			http.Error(w, err.Error(), http.StatusForbidden)
		}
	})
	ask("/keys", func(w http.ResponseWriter, q Question) {
		if !m.known(q.User) {
			return
		}
		u, _ := model.User(m.auth.View(), q.User)
		for _, k := range model.SSHKeys(u) {
			// Written again, so that no option of sshd gets in.
			if key := model.PublicKey(k.Key); key != nil {
				fmt.Fprintln(w, model.KeyLine(key))
			}
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		id, _ := r.Context().Value(idKey{}).(int)
		name := m.byID(id)
		if name == "" {
			http.Error(w, "only for users of the firewall", http.StatusForbidden)
			return
		}
		p := &Peer{Name: name, Address: address(r.Header.Get(AddressHeader)), m: m}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, p)))
	})
	return mux
}

func address(s string) string {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return Local
}

// Serve answers on the socket until ctx ends.
func (m *Manager) Serve(ctx context.Context, a *auth.Auth, next http.Handler) error {
	m.auth = a
	if !m.enabled {
		return nil
	}
	path := filepath.Join(m.run, Socket)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // the kernel says who opens it
		return errors.Join(err, l.Close())
	}
	h := &http.Server{Handler: m.handler(next), ConnContext: peerID, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	go func() {
		<-ctx.Done()
		_ = h.Close()
	}()
	go func() {
		if err := h.Serve(l); !strings.Contains(err.Error(), "closed") {
			slog.Error("users cannot sign in on the console and with SSH", "error", err)
		}
	}()
	return nil
}
