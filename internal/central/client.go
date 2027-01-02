package central

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	clientFile = "central-client.json"
	// Author of the versions that hold what the server sent. No user can have
	// this name, because of the space.
	author = "central server"
	// After this many times without reaching the server with a bundle, it waits
	// for a change here or for another bundle.
	maxAttempts = 2
	keepRecords = 200
	lostServer  = "The server could not be reached with these shared configurations, so they were undone"
)

// record says what a version of the configuration has from the server. It holds
// for later versions too, until the next record.
type record struct {
	Version int      `json:"version"`
	Digest  string   `json:"digest"`
	Placed  []Placed `json:"placed"`
}

// saved is what a client keeps, so that it can do without the server.
type saved struct {
	Server    string   `json:"server"`              // fingerprint
	Held      *Signed  `json:"held,omitempty"`      // the last good bundle
	Candidate *Signed  `json:"candidate,omitempty"` // a newer one, not in force or not proven yet
	Refused   string   `json:"refused,omitempty"`   // why the candidate is not in force
	Attempts  int      `json:"attempts,omitempty"`
	TriedOn   int      `json:"triedOn,omitempty"` // version that ran when it was refused
	Records   []record `json:"records"`
}

type client struct {
	m      *Manager
	id     *peer.Identity
	cfg    api.Central
	cancel context.CancelFunc
	ctx    context.Context
	wg     sync.WaitGroup
	wake   chan struct{}
	redial chan struct{}

	// Never call the engine while holding this: the engine calls Guard and
	// Loaded, which need it too.
	mu        sync.Mutex
	saved     saved
	heldB     Bundle
	candB     Bundle
	trying    int       // version that waits for contact with the server
	busy      bool      // putting the candidate in force
	triedAt   time.Time // when the candidate was refused
	conn      net.Conn
	connected bool
	address   string
	last      time.Time
	err       string
}

// forget removes what a server left behind, once this firewall left it.
func forget(m *Manager) {
	if err := os.Remove(m.path(clientFile)); err == nil {
		slog.Info("this firewall no longer follows a central server")
	}
}

func startClient(ctx context.Context, m *Manager, id *peer.Identity, cfg api.Central) *client {
	c := &client{m: m, id: id, cfg: cfg, wake: make(chan struct{}, 1), redial: make(chan struct{}, 1)}
	c.ctx, c.cancel = context.WithCancel(ctx)
	if err := store.ReadJSON(m.path(clientFile), &c.saved); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Error("the shared configurations are unreadable and will be fetched again", "error", err)
		c.saved = saved{}
	}
	if c.saved.Server != model.Str(cfg.ServerKey) {
		c.saved = saved{Server: model.Str(cfg.ServerKey)}
	}
	read := func(s **Signed) (b Bundle) {
		if *s != nil {
			var err error
			if b, err = (*s).open(c.saved.Server, model.Str(cfg.Name)); err != nil {
				slog.Error("a stored bundle is not usable", "error", err)
				*s = nil
			}
		}
		return b
	}
	c.heldB, c.candB = read(&c.saved.Held), read(&c.saved.Candidate)
	c.renewRecords()
	c.wg.Go(c.work)
	c.wg.Go(c.connect)
	return c
}

func (c *client) stop() {
	c.cancel()
	c.wg.Wait()
}

func (c *client) kick() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *client) save() {
	c.saved.Records = c.saved.Records[max(0, len(c.saved.Records)-keepRecords):]
	if err := store.WriteJSON(c.m.path(clientFile), c.saved); err != nil {
		slog.Error("cannot store the shared configurations", "error", err)
	}
}

// at returns what version n has from the server. The mutex must be held.
func (c *client) at(n int) record {
	for _, r := range slices.Backward(c.saved.Records) {
		if r.Version <= n {
			return r
		}
	}
	return record{}
}

// held returns the bundle in force and what version n has from the server. A
// negative n means the newest version that is not on trial.
func (c *client) held(n int) (Bundle, []Placed, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.saved.Held == nil {
		return Bundle{}, nil, false
	}
	if n < 0 {
		n = int(^uint(0) >> 1)
		if c.trying != 0 {
			n = c.trying - 1
		}
	}
	return c.heldB, c.at(n).Placed, true
}

// ---- putting bundles in force ----

func (c *client) work() {
	for {
		wait := c.step()
		select {
		case <-c.ctx.Done():
			return
		case <-c.wake:
		case <-time.After(wait):
		}
	}
}

// step does what is to be done now, and says when to look again.
func (c *client) step() time.Duration {
	const soon = time.Second
	cfg, v := c.m.engine.Running()
	c.mu.Lock()
	trying := c.trying
	if trying == 0 {
		// Versions that were undone, also by a restart, left their records.
		c.saved.Records = slices.DeleteFunc(c.saved.Records, func(r record) bool { return r.Version > v.Version })
	}
	digest := ""
	if c.saved.Candidate != nil {
		digest = c.candB.whole()
	}
	proven := trying == 0 && digest != "" && c.at(v.Version).Digest == digest && v.ConfirmBy == nil
	refused, attempts := c.saved.Refused, c.saved.Attempts
	again := time.Since(c.triedAt) > c.m.time.retry && attempts < maxAttempts || v.Version != c.saved.TriedOn
	held := c.saved.Held != nil
	c.mu.Unlock()
	switch {
	case trying != 0 && v.Version != trying:
		c.mu.Lock()
		c.trying = 0
		c.saved.Records = slices.DeleteFunc(c.saved.Records, func(r record) bool { return r.Version > v.Version })
		c.saved.Attempts++
		c.mu.Unlock()
		c.refuse(lostServer, v.Version)
		return soon
	case trying != 0 && v.ConfirmBy == nil, proven:
		c.keep()
		return soon
	case trying != 0:
		return soon
	case digest != "" && (refused == "" || again):
		c.apply(v)
		return soon
	case held && v.ConfirmBy == nil:
		c.repair(cfg, v)
	}
	return c.m.time.tick
}

func (c *client) refuse(why string, on int) {
	c.mu.Lock()
	news := c.saved.Refused != why
	c.saved.Refused, c.saved.TriedOn, c.triedAt = why, on, time.Now()
	c.save()
	c.mu.Unlock()
	if news {
		events.Publish("shared-configuration-refused", model.Str(c.cfg.Name), why)
	}
}

// keep makes the candidate the last good bundle.
func (c *client) keep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.trying = 0
	if c.saved.Candidate == nil {
		return
	}
	c.saved.Held, c.heldB = c.saved.Candidate, c.candB
	c.saved.Candidate, c.candB, c.saved.Refused, c.saved.Attempts = nil, Bundle{}, "", 0
	c.save()
}

// limited says why the bundle asks for more than this firewall allows.
func (c *client) limited(b Bundle) error {
	if c.m.Rights()&model.Manage == 0 && b.touchesAccess() {
		return errors.New("this firewall does not let its server change who may do what, such as groups, sign-in and the SSH bastion")
	}
	return nil
}

func (c *client) apply(v api.Version) {
	c.mu.Lock()
	b, old := c.candB, c.at(v.Version).Placed
	c.busy = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.busy = false
		c.mu.Unlock()
	}()
	if err := c.limited(b); err != nil {
		c.refuse(err.Error(), v.Version)
		return
	}
	var placed []Placed
	first := true
	comment := fmt.Sprintf("Shared configurations %s, from version %d of the server", cmp.Or(strings.Join(b.Shared, ", "), "taken away"), b.Version)
	next, err := c.m.engine.Take(c.ctx, author, comment, c.m.time.confirm, func(cfg *model.Config) error {
		out, now, err := b.put(*cfg, old)
		if err != nil {
			return err
		}
		if first { // later it runs on the draft
			placed, first = now, false
		}
		*cfg = out
		return nil
	})
	note := func(n int) {
		c.saved.Records = append(slices.DeleteFunc(c.saved.Records, func(r record) bool { return r.Version >= n }), record{n, b.whole(), placed})
		c.save()
	}
	switch {
	case errors.Is(err, engine.ErrNoChanges):
		c.mu.Lock()
		note(v.Version)
		c.mu.Unlock()
		c.keep()
	case errors.Is(err, engine.ErrPending):
		// Somebody here is trying something. Theirs goes first.
	case err != nil:
		var ps engine.Problems
		why := err.Error()
		if errors.As(err, &ps) {
			why = "It does not fit this firewall: " + explain(ps)
		}
		c.refuse(why, v.Version)
	default:
		c.mu.Lock()
		c.trying, c.saved.Refused = next.Version, ""
		note(next.Version)
		if c.conn != nil {
			c.conn.Close() // only a new connection proves that the server is in reach
		}
		c.mu.Unlock()
		select {
		case c.redial <- struct{}{}:
		default:
		}
	}
}

func explain(ps []api.Problem) string {
	var out []string
	for i, p := range ps {
		if i == 5 {
			out = append(out, fmt.Sprintf("and %d more", len(ps)-i))
			break
		}
		out = append(out, strings.Join(p.Path, " ")+": "+p.Message)
	}
	return strings.Join(out, "; ")
}

// repair puts back what the server insists on, after a change that went around
// the API, such as an edited configuration file.
func (c *client) repair(cfg model.Config, v api.Version) {
	b, placed, ok := c.held(v.Version)
	if !ok {
		return
	}
	if d, err := b.broken(cfg, placed); err != nil || len(d) == 0 {
		return
	}
	var now []Placed
	first := true
	next, err := c.m.engine.Take(c.ctx, author, "Put back what the central server manages", 0, func(cfg *model.Config) error {
		out, p, err := b.put(*cfg, placed)
		if err != nil {
			return err
		}
		if first {
			now, first = p, false
		}
		*cfg = out
		return nil
	})
	if err != nil {
		slog.Error("cannot put back what the central server manages", "error", err)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.saved.Records = append(c.saved.Records, record{next.Version, b.whole(), now})
	c.save()
}

// ---- connection ----

// connect stays connected to one of the addresses of the server.
func (c *client) connect() {
	const longest = 30 * time.Second
	addrs := model.List(c.cfg.Addresses)
	pause := time.Second
	for i := 0; c.ctx.Err() == nil; i++ {
		a := model.CentralAddress(addrs[i%len(addrs)])
		c.mu.Lock()
		proves := c.trying // only a connection made from now on proves it
		c.mu.Unlock()
		t, err := peer.Dial(c.ctx, c.id, a, model.Str(c.cfg.ServerKey), protoLink)
		if err == nil {
			err = c.serve(t, a, proves)
		}
		c.mu.Lock()
		if c.last.After(time.Now().Add(-pause)) || c.trying != 0 {
			pause = time.Second // it worked until now
		}
		c.connected, c.conn = false, nil
		if c.err = "The server ended the connection"; err != nil {
			c.err = err.Error()
		}
		c.mu.Unlock()
		wait := pause/2 + rand.N(pause/2)
		if (i+1)%len(addrs) == 0 {
			pause = min(pause*2, longest)
		}
		select {
		case <-c.ctx.Done():
		case <-c.redial:
		case <-time.After(wait):
		}
	}
}

// serve answers the server on t until the connection ends.
func (c *client) serve(t *tls.Conn, address string, proves int) error {
	defer t.Close()
	defer context.AfterFunc(c.ctx, func() { t.Close() })()
	c.mu.Lock()
	c.conn = t
	late := proves != c.trying // the version changed while dialling
	c.mu.Unlock()
	if late {
		return errors.New("connecting again")
	}
	// ServeConn does not wait for its handlers, and one of them must not confirm
	// or store anything after this client stopped.
	var open handlers
	defer open.close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /state", open.track(func(w http.ResponseWriter, _ *http.Request) {
		c.contact(address, proves)
		reply(w, c.state())
	}))
	mux.HandleFunc("PUT /bundle", open.track(func(w http.ResponseWriter, r *http.Request) {
		var s Signed
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxMessage)).Decode(&s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		} else if code, err := c.receive(s); err != nil {
			http.Error(w, err.Error(), code)
		} else {
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	mux.HandleFunc("POST /preview", open.track(func(w http.ResponseWriter, r *http.Request) {
		var b Bundle
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxMessage)).Decode(&b); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p, err := c.preview(b)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		reply(w, p)
	}))
	mux.HandleFunc("PUT /guest-images", open.track(func(w http.ResponseWriter, r *http.Request) {
		var in map[string][]byte
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxMessage)).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		} else if c.m.Images == nil {
			http.NotFound(w, r)
		} else if err := c.m.Images.ImportImages(in); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		}
	}))
	mux.HandleFunc("GET /addresses", open.track(func(w http.ResponseWriter, r *http.Request) {
		if c.m.Uses == nil {
			http.NotFound(w, r)
			return
		}
		reply(w, c.m.Uses(r.Context()))
	}))
	if c.m.API != nil {
		mux.Handle("/api/v1/", c.m.API)
	}
	(&http2.Server{ReadIdleTimeout: 20 * time.Second, PingTimeout: 10 * time.Second}).ServeConn(t, &http2.ServeConnOpts{Context: c.ctx, Handler: mux})
	return nil
}

// handlers lets their connection wait for them.
type handlers struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func (h *handlers) track(f http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return
		}
		h.wg.Add(1)
		h.mu.Unlock()
		defer h.wg.Done()
		f(w, r)
	}
}

func (h *handlers) close() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.wg.Wait()
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// contact notes that the server was here. That proves a version that was in
// force before the connection was made.
func (c *client) contact(address string, version int) {
	c.mu.Lock()
	c.connected, c.address, c.last, c.err = true, address, time.Now(), ""
	proven := version != 0 && c.trying == version
	c.mu.Unlock()
	if proven {
		if _, err := c.m.engine.ConfirmVersion(version); err != nil {
			slog.Error("cannot confirm the shared configurations", "error", err)
		}
		c.kick()
	}
}

func (c *client) state() state {
	cfg, v := c.m.engine.Running()
	fault := c.m.engine.Fault()
	zones := []string{}
	for _, z := range cfg.Zones {
		zones = append(zones, z.Name)
	}
	var missing []string
	if c.m.Images != nil {
		missing = c.m.Images.MissingImages(cfg)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := state{Images: missing, Zones: zones, Hostname: cfg.System.Hostname, Software: c.m.software, Version: v.Version, Fault: fault, Refused: c.saved.Refused}
	if c.saved.Held != nil {
		s.Digest, s.IDs, s.Issued = c.heldB.digest(), c.heldB.ids(), c.heldB.Issued
	}
	if c.saved.Candidate != nil {
		s.Candidate = c.candB.digest()
		if c.candB.Issued.After(s.Issued) {
			s.Issued = c.candB.Issued
		}
	}
	return s
}

func (c *client) receive(s Signed) (int, error) {
	b, err := s.open(model.Str(c.cfg.ServerKey), model.Str(c.cfg.Name))
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case err != nil:
		return http.StatusUnprocessableEntity, err
	case c.trying != 0 || c.busy:
		return http.StatusConflict, errors.New("still trying an earlier one")
	case c.saved.Held != nil && !b.Issued.After(c.heldB.Issued) || c.saved.Candidate != nil && !b.Issued.After(c.candB.Issued):
		return http.StatusUnprocessableEntity, errors.New("this is older than what the firewall has")
	}
	c.saved.Candidate, c.candB, c.saved.Refused, c.saved.Attempts = &s, b, "", 0
	c.save()
	c.kick()
	return 0, nil
}

func (c *client) preview(b Bundle) (api.CentralPreview, error) {
	p := api.CentralPreview{Changes: []api.Change{}, Problems: []api.Problem{}}
	if err := errors.Join(b.known(), c.limited(b)); err != nil {
		return p, err
	}
	cfg, v := c.m.engine.Running()
	c.mu.Lock()
	placed := c.at(v.Version).Placed
	c.mu.Unlock()
	next, _, err := b.put(cfg, placed)
	if err != nil {
		return p, err
	}
	p.Changes, p.Problems = model.Diff(cfg, next), model.Validate(next)
	return p, nil
}

func (c *client) status(out *api.CentralStatus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := &api.CentralLink{Connected: c.connected, Trying: c.trying != 0, Shared: []string{}}
	for to, v := range map[**string]string{&l.Address: c.address, &l.Error: c.err, &l.Refused: c.saved.Refused} {
		if v != "" {
			*to = &v
		}
	}
	if !c.last.IsZero() {
		l.LastContact = &c.last
	}
	overridden := []api.OverriddenSetting{}
	if c.saved.Held != nil {
		l.Shared, l.Version, l.Issued = c.heldB.Shared, &c.heldB.Version, &c.heldB.Issued
		for _, p := range c.at(int(^uint(0) >> 1)).Placed {
			if !p.Enforced {
				continue
			}
			out.Managed = append(out.Managed, p.Path)
			if p.Old != nil && !reflect.DeepEqual(p.Old, p.Value) {
				own, err := commands(p)
				if err != nil {
					slog.Error("cannot show what the server replaced", "error", err)
				}
				overridden = append(overridden, api.OverriddenSetting{Path: p.Path, Own: own})
			}
		}
	}
	out.Server, out.Overridden = l, &overridden
}

// commands writes what the firewall had itself where p is now, without secrets.
func commands(p Placed) ([]string, error) {
	j, err := json.Marshal(p.Old) // a copy
	if err != nil {
		return nil, err
	}
	var old any
	if err := json.Unmarshal(j, &old); err != nil {
		return nil, err
	}
	t := conf.Tree{}
	n, at := follow(t, p.Path)
	if n == nil {
		return []string{}, nil // a setting that this software no longer has
	}
	if at[n.JSON] = old; n.Kind == schema.Collection {
		at[n.JSON] = []any{old}
	}
	if err := schema.Secrets(t, func([]string, string) (string, error) { return model.SecretMask, nil }); err != nil {
		return nil, err
	}
	return conf.Commands(t, nil)
}

// Join makes this firewall follow the server that made the code.
func (m *Manager) Join(ctx context.Context, user, text string) error {
	c := m.engine.View()
	if model.IsServer(c) || model.IsClient(c) {
		return errors.New("this firewall is a server or has joined one already. Leave that first")
	}
	var x code
	// The server shows the whole command.
	text = strings.TrimPrefix(strings.TrimSpace(text), "central join ")
	b, err := base64.RawURLEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil || json.Unmarshal(b, &x) != nil || x.Key == "" || len(x.Addresses) == 0 {
		return errors.New("this is not a code from a central server. Copy all of it")
	}
	id, err := m.id()
	if err != nil {
		return err
	}
	var t *tls.Conn
	var errs []error
	for _, a := range x.Addresses {
		if t, err = peer.Dial(ctx, id, model.CentralAddress(a), x.Key, protoJoin); err == nil {
			break
		}
		errs = append(errs, fmt.Errorf("%s: %w", a, err))
	}
	if t == nil {
		return fmt.Errorf("the server does not answer. Check that its zone has access to central. %w", errors.Join(errs...))
	}
	defer t.Close()
	_ = t.SetDeadline(time.Now().Add(time.Minute)) // the server commits before it answers
	if err := json.NewEncoder(t).Encode(joinRequest{x.Secret}); err != nil {
		return err
	}
	var a joinAnswer
	if err := json.NewDecoder(io.LimitReader(t, 10000)).Decode(&a); err != nil {
		return fmt.Errorf("the server did not answer: %w", err)
	}
	if a.Error != "" {
		return fmt.Errorf("the server said: %s", a.Error)
	}
	_, err = m.engine.Change(ctx, user, "Joined a central server as "+a.Name, 0, func(c *model.Config) error {
		role := api.CentralRoleClient
		c.Central = &api.Central{Role: &role, Name: &a.Name, Addresses: &x.Addresses, ServerKey: &x.Key, ServerRole: model.Central(*c).ServerRole}
		return nil
	})
	return err
}
