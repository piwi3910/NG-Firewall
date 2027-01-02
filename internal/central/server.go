package central

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	invitationTime = 24 * time.Hour
	askTime        = 15 * time.Second
	maxMessage     = 32 << 20
	// At once, so that a slow line can take it within askTime. The rest follows.
	maxImages = 2 << 20
	// Anyone on the internet can start a handshake.
	maxHandshakes = 64
)

var (
	// ErrOffline is returned for a firewall that is not connected.
	ErrOffline = errors.New("this firewall is not connected")
	// ErrUnknown is returned for a firewall that this server does not manage.
	ErrUnknown = errors.New("this server does not manage such a firewall")
	// ErrNotServer is returned on a firewall that does not manage others.
	ErrNotServer = errors.New("this firewall does not manage others. Make it a server first")
	errCode      = errors.New("the code is wrong, used or too old. Make a new one at the server")
)

// state is what a firewall tells the server.
type state struct {
	Hostname  string    `json:"hostname"`
	Software  string    `json:"software"`
	Version   int       `json:"version"`
	Zones     []string  `json:"zones"`
	Fault     string    `json:"fault,omitempty"`
	Digest    string    `json:"digest"`        // of the bundle it keeps
	IDs       string    `json:"ids,omitempty"` // of the uuids in it, missing with software from before them
	Issued    time.Time `json:"issued"`        // the newest it saw
	Candidate string    `json:"candidate,omitempty"`
	Refused   string    `json:"refused,omitempty"`
	Images    []string  `json:"images,omitempty"` // that its login page shows and it does not have
}

type link struct {
	name, key string
	addr      string
	conn      *tls.Conn
	http      *http2.ClientConn
	wake      chan struct{}

	// Guarded by the mutex of the server.
	state  state
	inSync bool
	want   string // digest of the bundle it should have
}

type server struct {
	m      *Manager
	id     *peer.Identity
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu    sync.Mutex
	links map[string]*link     // by name
	seen  map[string]time.Time // last contact
	last  map[string]state
	gone  map[string]bool // reported as offline
	uses  map[string]usesOf
	since time.Time
}

func startServer(ctx context.Context, m *Manager, id *peer.Identity, port int) (*server, error) {
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}
	s := &server{m: m, id: id, links: map[string]*link{}, seen: map[string]time.Time{}, last: map[string]state{}, gone: map[string]bool{}, uses: map[string]usesOf{}, since: time.Now()}
	s.ctx, s.cancel = context.WithCancel(ctx)
	context.AfterFunc(s.ctx, func() { l.Close() })
	s.wg.Go(func() { s.accept(l) })
	slog.Info("managing other firewalls", "address", l.Addr())
	return s, nil
}

func (s *server) stop() {
	s.cancel()
	s.wg.Wait()
}

// kick makes every link look at the configuration again.
func (s *server) kick() {
	c, _ := s.m.engine.Running()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.links {
		select {
		case l.wake <- struct{}{}:
		default:
		}
	}
	for _, f := range model.List(model.Central(c).Firewalls) {
		seen := s.seen[f.Name]
		if seen.Before(s.since) {
			seen = s.since
		}
		away := s.links[f.Name] == nil && time.Since(seen) > s.m.time.offline && !model.Bool(f.Disabled)
		if away && !s.gone[f.Name] {
			events.Publish("firewall-offline", f.Name, fmt.Sprintf("The firewall %s has lost its connection to this central server", f.Name))
		} else if s.gone[f.Name] && s.links[f.Name] != nil {
			events.Publish("firewall-online", f.Name, fmt.Sprintf("The firewall %s is connected to this central server again", f.Name))
		} else if s.gone[f.Name] {
			away = true
		}
		s.gone[f.Name] = away
	}
}

// byKey finds the firewall with a key.
func (s *server) byKey(key string) (api.ManagedFirewall, bool) {
	c := s.m.engine.View()
	for _, f := range model.List(model.Central(c).Firewalls) {
		if model.Str(f.Key) == key && !model.Bool(f.Disabled) {
			return f, true
		}
	}
	return api.ManagedFirewall{}, false
}

func joins(cs tls.ConnectionState) bool {
	return cs.NegotiatedProtocol == protoJoin || cs.NegotiatedProtocol == nextProtoJoin
}

func (s *server) accept(l net.Listener) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{s.id.Certificate}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true,
		NextProtos: []string{protoLink, protoJoin, nextProtoLink, nextProtoJoin},
		VerifyConnection: func(cs tls.ConnectionState) error {
			// Joining is proven with a code instead.
			if _, ok := s.byKey(peer.Of(cs)); !ok && !joins(cs) {
				return errors.New("this firewall has not joined")
			}
			return nil
		},
	}
	free := make(chan struct{}, maxHandshakes)
	for {
		c, err := l.Accept()
		if s.ctx.Err() != nil {
			return
		} else if err != nil {
			slog.Warn("central management cannot accept a connection", "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case free <- struct{}{}:
		default:
			c.Close()
			continue
		}
		s.wg.Go(func() {
			defer c.Close()
			defer context.AfterFunc(s.ctx, func() { c.Close() })()
			t := tls.Server(c, cfg)
			_ = c.SetDeadline(time.Now().Add(peer.HandshakeTime))
			err := t.HandshakeContext(s.ctx)
			if err == nil && joins(t.ConnectionState()) {
				s.joining(t)
				err = errors.New("done")
			}
			<-free
			if err != nil {
				slog.Debug("central connection ended", "from", c.RemoteAddr(), "error", err)
				return
			}
			_ = c.SetDeadline(time.Time{})
			s.serve(t)
		})
	}
}

// serve keeps one firewall up to date until its connection ends.
func (s *server) serve(t *tls.Conn) {
	key := peer.Of(t.ConnectionState())
	f, ok := s.byKey(key)
	if !ok {
		return
	}
	h, err := (&http2.Transport{ReadIdleTimeout: 15 * time.Second, PingTimeout: 10 * time.Second}).NewClientConn(t)
	if err != nil {
		return
	}
	host, _, _ := net.SplitHostPort(t.RemoteAddr().String())
	l := &link{name: f.Name, key: key, addr: host, conn: t, http: h, wake: make(chan struct{}, 1)}
	s.mu.Lock()
	if old := s.links[f.Name]; old != nil {
		old.conn.Close()
	}
	s.links[f.Name] = l
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.links[f.Name] == l {
			delete(s.links, f.Name)
		}
	}()
	// Known from the start, in case it is needed while the firewall is away.
	s.wg.Go(func() { s.askUses(s.ctx, l) })
	tick := time.NewTicker(s.m.time.tick)
	defer tick.Stop()
	for {
		if err := s.sync(l); err != nil {
			slog.Info("lost a managed firewall", "name", l.name, "error", err)
			return
		}
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		case <-l.wake:
		}
	}
}

func (l *link) ask(ctx context.Context, method, path string, body, answer any) error {
	ctx, cancel := context.WithTimeout(ctx, askTime)
	defer cancel()
	var b bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&b).Encode(body); err != nil {
			return err
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, "https://firewall"+path, &b)
	if err != nil {
		return err
	}
	w, err := l.http.RoundTrip(r)
	if err != nil {
		return err
	}
	defer w.Body.Close()
	if w.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(w.Body, 1000))
		return &refusal{w.StatusCode, strings.TrimSpace(string(msg))}
	}
	if answer == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(w.Body, maxMessage)).Decode(answer)
}

// refusal is an answer of a firewall that is not what was asked for.
type refusal struct {
	code int
	msg  string
}

func (r *refusal) Error() string { return r.msg }

func (s *server) sync(l *link) error {
	if f, ok := s.byKey(l.key); !ok || f.Name != l.name {
		return errors.New("it was taken out or turned off")
	}
	var st state
	if err := l.ask(s.ctx, "GET", "/state", nil, &st); err != nil {
		return err
	}
	c, v := s.m.engine.Running()
	b, err := build(c, v.Version, l.name)
	if err != nil {
		return err
	}
	want := b.digest()
	s.mu.Lock()
	l.state, l.want, l.inSync = st, want, st.Digest == want && (st.IDs == "" || st.IDs == b.ids()) && st.Candidate == ""
	s.seen[l.name], s.last[l.name] = time.Now(), st
	s.mu.Unlock()
	if err := s.sendImages(l, c, st.Images); err != nil {
		return err
	}
	// An unconfirmed commit can still go back, so nobody else gets it yet.
	if v.ConfirmBy != nil || l.inSync || st.Candidate == want {
		return nil
	}
	b.Issued = time.Now().UTC()
	if !b.Issued.After(st.Issued) { // the clock went back, or this server was restored
		b.Issued = st.Issued.Add(time.Millisecond)
	}
	signed, err := b.sign(s.id.Key)
	if err != nil {
		return err
	}
	err = l.ask(s.ctx, "PUT", "/bundle", signed, nil)
	var no *refusal
	if errors.As(err, &no) {
		if no.code != http.StatusConflict { // busy with an earlier one
			slog.Warn("a firewall did not take its shared configurations", "name", l.name, "error", err)
		}
		return nil
	}
	return err
}

// sendImages gives a firewall what it misses, if a shared configuration for it has it.
func (s *server) sendImages(l *link, c model.Config, missing []string) error {
	if s.m.Images == nil || len(missing) == 0 {
		return nil
	}
	var shared []string
	for _, x := range model.SharedConfigs(c) {
		if x.Config != nil && !model.Bool(x.Disabled) && (model.Bool(x.All) || slices.Contains(model.List(x.Firewalls), l.name)) {
			shared = append(shared, model.GuestImages(*x.Config)...)
		}
	}
	images := s.m.Images.ImagesOf(slices.DeleteFunc(slices.Clone(missing), func(n string) bool { return !slices.Contains(shared, n) }), maxImages)
	if len(images) == 0 {
		return nil
	}
	err := l.ask(s.ctx, "PUT", "/guest-images", images, nil)
	if no := (*refusal)(nil); errors.As(err, &no) {
		slog.Warn("a firewall did not take the images of its login page", "name", l.name, "error", err)
		return nil
	}
	return err
}

func (s *server) status() []api.ManagedFirewallStatus {
	c := s.m.engine.View()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []api.ManagedFirewallStatus{}
	for _, f := range model.List(model.Central(c).Firewalls) {
		x := api.ManagedFirewallStatus{Name: f.Name}
		if t, ok := s.seen[f.Name]; ok {
			st := s.last[f.Name]
			x.LastContact, x.Hostname, x.SoftwareVersion, x.Version = &t, &st.Hostname, &st.Software, &st.Version
			x.Zones = &st.Zones
			if st.Fault != "" {
				x.Fault = &st.Fault
			}
		}
		if l := s.links[f.Name]; l != nil {
			x.Connected, x.Address, x.InSync = true, &l.addr, l.inSync
			if l.state.Refused != "" && l.state.Candidate == l.want {
				x.Refused = model.Ptr(l.state.Refused)
			}
		}
		out = append(out, x)
	}
	return out
}

func (s *server) link(name string) *link {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.links[name]
}

// Transport sends requests to the API of a managed firewall.
func (m *Manager) Transport(name string) (http.RoundTripper, error) {
	s, _ := m.parts()
	if s == nil {
		return nil, ErrNotServer
	}
	if l := s.link(name); l != nil {
		return l.http, nil
	}
	if slices.ContainsFunc(model.List(model.Central(m.engine.View()).Firewalls), func(f api.ManagedFirewall) bool { return f.Name == name }) {
		return nil, ErrOffline
	}
	return nil, ErrUnknown
}

// Preview asks the firewalls what the draft would change on them.
func (m *Manager) Preview(ctx context.Context) ([]api.CentralPreview, error) {
	s, _ := m.parts()
	if s == nil {
		return nil, ErrNotServer
	}
	c := m.engine.RawDraft()
	_, v := m.engine.Running()
	var out []*api.CentralPreview
	var wg sync.WaitGroup
	for _, f := range model.List(model.Central(c).Firewalls) {
		if model.Bool(f.Disabled) {
			continue
		}
		b, err := build(c, v.Version, f.Name)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		l, st := s.links[f.Name], s.last[f.Name]
		s.mu.Unlock()
		if st.Digest == b.digest() {
			continue
		}
		p := &api.CentralPreview{Firewall: f.Name, Changes: []api.Change{}, Problems: []api.Problem{}}
		out = append(out, p)
		if l == nil {
			p.Error = model.Ptr(ErrOffline.Error())
			continue
		}
		wg.Go(func() {
			if err := l.ask(ctx, "POST", "/preview", b, p); err != nil {
				p.Error = model.Ptr(err.Error())
			}
			p.Firewall = f.Name
		})
	}
	wg.Wait()
	all := []api.CentralPreview{}
	for _, p := range out {
		all = append(all, *p)
	}
	return all, nil
}

// ---- joining ----

type invitation struct {
	Name    string    `json:"name"`
	Expires time.Time `json:"expires"`
}

// code is what an administrator carries from the server to the firewall. The
// fingerprint in it keeps anyone else from posing as the server.
type code struct {
	Addresses []string `json:"a"`
	Key       string   `json:"k"`
	Secret    string   `json:"s"`
}

type joinRequest struct {
	Secret string `json:"secret"`
}

type joinAnswer struct {
	Name  string `json:"name,omitempty"`
	Error string `json:"error,omitempty"`
}

const invitationsFile = "central-invitations.json"

var inviting sync.Mutex

// invitations lets change work on the open invitations, by hash of the secret.
func (m *Manager) invitations(change func(all map[string]invitation) error) error {
	inviting.Lock()
	defer inviting.Unlock()
	all := map[string]invitation{}
	_ = store.ReadJSON(m.path(invitationsFile), &all)
	for k, i := range all {
		if time.Now().After(i.Expires) {
			delete(all, k)
		}
	}
	if err := change(all); err != nil {
		return err
	}
	return store.WriteJSON(m.path(invitationsFile), all)
}

func hashed(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// Invite makes a code with which a firewall can join once.
func (m *Manager) Invite(ctx context.Context, name string) (api.CentralCode, error) {
	var out api.CentralCode
	c := m.engine.View()
	if !model.IsServer(c) {
		return out, ErrNotServer
	}
	id, err := m.id()
	if err != nil {
		return out, err
	}
	x := code{Key: id.Fingerprint, Secret: rand.Text()}
	for _, a := range model.List(model.Central(c).Addresses) {
		if _, _, err := net.SplitHostPort(a); err != nil {
			a = net.JoinHostPort(strings.Trim(a, "[]"), fmt.Sprint(model.CentralServerPort(c)))
		}
		x.Addresses = append(x.Addresses, a)
	}
	j, err := json.Marshal(x)
	if err != nil {
		return out, err
	}
	out.Code, out.Expires = base64.RawURLEncoding.EncodeToString(j), time.Now().Add(invitationTime)
	defer m.replicate(ctx)
	return out, m.invitations(func(all map[string]invitation) error {
		for k, i := range all {
			if i.Name == name { // only the newest code for a name works
				delete(all, k)
			}
		}
		all[hashed(x.Secret)] = invitation{name, out.Expires}
		return nil
	})
}

func (s *server) joining(t *tls.Conn) {
	var r joinRequest
	if err := json.NewDecoder(io.LimitReader(t, 1000)).Decode(&r); err != nil {
		return
	}
	var out joinAnswer
	name, err := s.m.admit(s.ctx, r.Secret, peer.Of(t.ConnectionState()))
	if err != nil {
		out.Error = err.Error()
		slog.Warn("a firewall could not join", "from", t.RemoteAddr(), "error", err)
	} else {
		out.Name = name
		events.Publish("firewall-joined", name, fmt.Sprintf("The firewall %s joined this central server from %s", name, t.RemoteAddr()))
	}
	_ = t.SetDeadline(time.Now().Add(peer.HandshakeTime))
	_ = json.NewEncoder(t).Encode(out)
	_ = t.CloseWrite()
}

// admit adds the firewall with key to the configuration if secret is good.
func (m *Manager) admit(ctx context.Context, secret, key string) (name string, err error) {
	err = m.invitations(func(all map[string]invitation) error {
		i, ok := all[hashed(secret)]
		if !ok {
			return errCode
		}
		name = i.Name
		_, err := m.engine.Change(ctx, "central server", "The firewall "+name+" joined", 0, func(c *model.Config) error {
			x := model.Central(*c)
			fs := slices.DeleteFunc(slices.Clone(model.List(x.Firewalls)), func(f api.ManagedFirewall) bool { return f.Name != name && model.Str(f.Key) == key })
			if n := slices.IndexFunc(fs, func(f api.ManagedFirewall) bool { return f.Name == name }); n >= 0 {
				fs[n].Key = &key
			} else {
				fs = append(fs, api.ManagedFirewall{Name: name, Key: &key})
			}
			x.Firewalls = &fs
			c.Central = &x
			return nil
		})
		if err == nil {
			delete(all, hashed(secret))
		}
		return err
	})
	m.replicate(ctx)
	return name, err
}
