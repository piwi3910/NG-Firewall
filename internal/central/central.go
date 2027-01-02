package central

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const keyFile = "central.key"

// Names of the two uses of the port of a server, for TLS to agree on.
const (
	protoJoin = "ngfw-central-join/1"
	protoLink = "ngfw-central-link/1"
	// Firewalls with the next name of the product may ask for these.
	nextProtoJoin = "kuvryn-guard-central-join/1"
	nextProtoLink = "kuvryn-guard-central-link/1"
)

// Images stores pictures by a name that tells what is in them.
type Images interface {
	ImagesOf(names []string, most int) map[string][]byte
	MissingImages(model.Config) []string
	ImportImages(map[string][]byte) error
}

// timings can be shortened by tests.
type timings struct {
	tick    time.Duration // how often a server asks its firewalls for their state
	confirm time.Duration // how long new shared configurations have to reach the server
	retry   time.Duration // before trying refused ones again
	offline time.Duration // before telling the administrator
}

var normal = timings{5 * time.Second, 2 * time.Minute, 10 * time.Minute, time.Minute}

// part is what runs for the role of this firewall.
type part interface {
	stop()
	kick()
}

// Manager does nothing until the configuration gives this firewall a role.
type Manager struct {
	dir      string
	software string
	time     timings
	engine   *engine.Engine
	// API answers requests that administrators send through the server.
	API http.Handler
	// Uses lists the addresses this firewall uses, for the address plan of a
	// server.
	Uses func(context.Context) []api.AddressUse
	// Images has the pictures that the login page for guests shows. It may be nil.
	Images Images
	// Active says whether this firewall plays its role. In a cluster only one
	// member does. Nil means yes.
	Active func() bool
	// Replicate copies the files of this package to the other member of a
	// cluster, before somebody relies on them. It may be nil.
	Replicate func(context.Context)

	wake chan struct{}

	mu     sync.Mutex
	known  *peer.Identity
	server *server
	client *client
}

// New makes a manager that keeps its files in dir.
func New(dir, software string) *Manager {
	return &Manager{dir: dir, software: software, time: normal, wake: make(chan struct{}, 1)}
}

func (m *Manager) active() bool { return m.Active == nil || m.Active() }

func (m *Manager) id() (*peer.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.known != nil {
		return m.known, nil
	}
	id, err := peer.Load(m.path(keyFile))
	m.known = id
	return id, err
}

func (m *Manager) replicate(ctx context.Context) {
	if m.Replicate != nil {
		m.Replicate(ctx)
	}
}

func (m *Manager) path(name string) string { return filepath.Join(m.dir, name) }

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (m *Manager) Running(model.Config) { m.kick() }

// Kick makes Run look at Active again.
func (m *Manager) Kick() { m.kick() }

func (m *Manager) kick() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Attach gives the engine, which is made after its followers.
func (m *Manager) Attach(e *engine.Engine) { m.engine = e }

// Run plays the role that the configuration asks for until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(m.time.tick)
	defer t.Stop()
	role := ""
	var now part
	if m.active() && !model.IsClient(m.engine.View()) {
		forget(m)
	}
	wasActive := m.active()
	for {
		c, _ := m.engine.Running()
		x := model.Central(c)
		want := ""
		active := m.active()
		if active && !wasActive {
			// The other member may have made or changed the key.
			m.mu.Lock()
			m.known = nil
			m.mu.Unlock()
		}
		wasActive = active
		switch {
		case !active:
			want = "none"
		case model.IsServer(c):
			want = fmt.Sprint("server ", model.CentralServerPort(c))
		case model.IsClient(c):
			want = strings.Join(append([]string{"client", model.Str(x.Name), model.Str(x.ServerKey), fmt.Sprint(m.limit(c))}, model.List(x.Addresses)...), " ")
		}
		if want != role {
			if now != nil {
				now.stop()
			}
			now = nil
			next, err := m.start(ctx, c, active)
			if err != nil {
				slog.Error("central management did not start", "error", err)
				want = "" // try again
			} else if next != nil {
				now = next
			}
			role = want
		}
		if now != nil {
			now.kick()
		}
		select {
		case <-ctx.Done():
			if now != nil {
				now.stop()
			}
			return
		case <-t.C:
		case <-m.wake:
		}
	}
}

func (m *Manager) start(ctx context.Context, c model.Config, active bool) (part, error) {
	m.mu.Lock()
	m.server, m.client = nil, nil
	m.mu.Unlock()
	if !active {
		return nil, nil
	}
	if !model.IsClient(c) {
		forget(m)
	}
	if !model.IsServer(c) && !model.IsClient(c) {
		return nil, nil
	}
	id, err := m.id()
	if err != nil {
		return nil, err
	}
	if model.IsServer(c) {
		s, err := startServer(ctx, m, id, model.CentralServerPort(c))
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.server = s
		return s, nil
	}
	x := startClient(ctx, m, id, model.Central(c))
	m.mu.Lock()
	defer m.mu.Unlock()
	m.client = x
	return x, nil
}

func (m *Manager) parts() (*server, *client) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.server, m.client
}

// Managed is returned for a change of something that only the server may change.
type Managed struct{ Path []string }

func (e *Managed) Error() string {
	return conf.PathWords(e.Path) + " comes from the central server. Change it there, or leave the server first"
}

// Guard refuses changes of what the server insists on. It is an engine.Guard.
func (m *Manager) Guard(old, next model.Config) error {
	_, cl := m.parts()
	if cl == nil || !model.IsClient(old) || !model.IsClient(next) || model.Str(model.Central(old).ServerKey) != model.Str(model.Central(next).ServerKey) {
		return nil
	}
	b, placed, ok := cl.held(-1)
	if !ok {
		return nil
	}
	now, err := b.broken(next, placed)
	if err != nil || len(now) == 0 {
		return err
	}
	before, err := b.broken(old, placed)
	if err != nil {
		return err
	}
	for _, x := range now {
		if !slices.ContainsFunc(before, func(y api.Change) bool { return slices.Equal(x.Path, y.Path) }) {
			return &Managed{x.Path}
		}
	}
	return nil
}

// Loaded is part of engine.Loader. Firewalls that joined and a server that this
// one joined stay when an earlier version returns, and so does what the server
// manages.
func (m *Manager) Loaded(n int, c, running model.Config) (model.Config, error) {
	switch {
	case model.IsClient(c) || model.IsClient(running):
		c.Central = model.Clone(running).Central
	case model.IsServer(running):
		x := model.Central(model.Clone(running))
		x.Shared = model.Central(c).Shared
		c.Central = &x
	}
	if _, cl := m.parts(); cl != nil && model.IsClient(running) {
		if b, placed, ok := cl.held(n); ok {
			out, _, err := b.put(c, placed)
			return out, err
		}
	}
	return c, nil
}

// Leave turns this firewall into one that nobody manages. It keeps the shared
// configurations as its own.
func (m *Manager) Leave(ctx context.Context, user string) error {
	_, err := m.engine.Change(ctx, user, "Left the central server", 0, func(c *model.Config) error {
		if !model.IsClient(*c) {
			return errors.New("this firewall did not join a server")
		}
		c.Central = nil
		return nil
	})
	return err
}

func (m *Manager) limit(c model.Config) model.Rights {
	r := model.Central(c).ServerRole
	if r == nil {
		return model.RightsOf(model.Ptr(api.RoleAdmin))
	}
	return model.RightsOf((*api.Role)(r))
}

// Rights is the most that people at the server may do on this firewall.
func (m *Manager) Rights() model.Rights { return m.limit(m.engine.View()) }

// Status says how the servers or firewalls on the other side are doing.
func (m *Manager) Status() api.CentralStatus {
	out := api.CentralStatus{Firewalls: []api.ManagedFirewallStatus{}, Managed: [][]string{}}
	s, cl := m.parts()
	if s != nil {
		out.Role = model.Ptr(api.CentralStatusRoleServer)
		out.Firewalls = s.status()
	}
	if cl != nil {
		out.Role = model.Ptr(api.CentralStatusRoleClient)
		cl.status(&out)
	}
	return out
}

// Export returns the files that another member of a cluster needs to play this
// role, by name. running is the version in force.
func (m *Manager) Export() map[string][]byte {
	out := map[string][]byte{}
	c, v := m.engine.Running()
	names := []string{}
	if model.IsServer(c) || model.IsClient(c) {
		names = append(names, keyFile)
	}
	if model.IsServer(c) {
		names = append(names, invitationsFile)
	}
	for _, n := range names {
		if b, err := os.ReadFile(m.path(n)); err == nil {
			out[n] = b
		}
	}
	if !model.IsClient(c) {
		return out
	}
	var s saved
	if store.ReadJSON(m.path(clientFile), &s) != nil {
		return out
	}
	// Versions have other numbers there, and one on trial is not sent. So only
	// the record of what is in force counts, from the first version on.
	n := v.Version
	if v.ConfirmBy != nil {
		n--
	}
	r := (&client{saved: s}).at(n)
	s.Records, s.Attempts, s.TriedOn, s.Refused = nil, 0, 0, ""
	if r.Version != 0 {
		r.Version = 1
		s.Records = []record{r}
	}
	if b, err := json.Marshal(s); err == nil {
		out[clientFile] = b
	}
	return out
}

// Files are the names that Export uses.
var Files = []string{keyFile, invitationsFile, clientFile}
