package cluster

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/http2"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/behaviour"
	"github.com/azrtydxb/Kuvryn-Guard/internal/central"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decoy"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/guests"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/quarantine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// Names of the two uses of the port, for TLS to agree on.
const (
	protoLink = "ngfw-cluster-link/1"
	protoJoin = "ngfw-cluster-join/1"
	// A member with the next name of the product may ask for these.
	nextProtoLink = "kuvryn-guard-cluster-link/1"
	nextProtoJoin = "kuvryn-guard-cluster-join/1"

	invitationTime = time.Hour
	askTime        = 30 * time.Second // the other side may commit
	maxMessage     = 64 << 20
	certPrefix     = "certificates/"
)

// hello is what a member tells about itself.
type hello struct {
	Software string   `json:"software"`
	Stamp    stamp    `json:"stamp"`
	Refused  string   `json:"refused,omitempty"`
	Fault    string   `json:"fault,omitempty"`
	Failed   []string `json:"failed"`
	Leads    bool     `json:"leads"`
	// Trial is a new version that may still go back, with a restart.
	Trial   bool                 `json:"trial,omitempty"`
	Files   map[string]string    `json:"files"`   // hashes
	Objects map[string]time.Time `json:"objects"` // when they changed
	// Guests tells whether both know the same guests.
	Guests string `json:"guests,omitempty"`
	// GuestImages are the images that the page for guests shows and this member has. An older version has no list.
	GuestImages *[]string `json:"guestImages,omitempty"`
	// Quarantine is the same for the devices in quarantine.
	Quarantine string `json:"quarantine,omitempty"`
	// Honeypot is the same for who connected to the honeypot.
	Honeypot string `json:"honeypot,omitempty"`
	// Usage is the same for when policies were last used.
	Usage string `json:"usage,omitempty"`
	// Behaviour is the same for what devices usually do.
	Behaviour string `json:"behaviour,omitempty"`
	// Down has the results of the monitors that run on this member.
	Down map[string]bool `json:"down,omitempty"`
}

func newSecret() string { return rand.Text() + rand.Text() }

// ---- this side answers ----

func (m *Manager) listen(ctx context.Context) (stop func(), err error) {
	id, err := m.id()
	if err != nil {
		return nil, err
	}
	// The rules only let the cable in.
	l, err := net.Listen("tcp", ":"+port(model.ClusterSyncPort))
	if err != nil {
		return nil, err
	}
	return m.serve(ctx, l, id), nil
}

func (m *Manager) serve(ctx context.Context, l net.Listener, id *peer.Identity) (stop func()) {
	s := &http.Server{
		Handler: m.handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		BaseContext:  func(net.Listener) context.Context { return ctx },
		ErrorLog:     slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	t := tls.NewListener(l, &tls.Config{
		Certificates: []tls.Certificate{id.Certificate}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true, NextProtos: []string{protoLink, protoJoin, nextProtoLink, nextProtoJoin},
		VerifyConnection: func(cs tls.ConnectionState) error {
			// Joining is proven with a code instead.
			if joins(cs) || m.known(peer.Of(cs)) {
				return nil
			}
			return errors.New("not a member")
		},
	})
	for _, p := range []string{protoLink, protoJoin, nextProtoLink, nextProtoJoin} {
		s.TLSNextProto[p] = func(s *http.Server, c *tls.Conn, h http.Handler) {
			(&http2.Server{IdleTimeout: time.Minute}).ServeConn(c, &http2.ServeConnOpts{Context: ctx, BaseConfig: s, Handler: h})
		}
	}
	go func() { _ = s.Serve(t) }()
	return func() { _ = s.Close() }
}

func joins(cs tls.ConnectionState) bool {
	return cs.NegotiatedProtocol == protoJoin || cs.NegotiatedProtocol == nextProtoJoin
}

// known reports whether key belongs to the other member.
func (m *Manager) known(key string) bool {
	id, err := m.id()
	return err == nil && key != id.Fingerprint && slices.ContainsFunc(model.List(m.cluster().Members), func(x api.ClusterMember) bool { return model.Str(x.Key) == key })
}

func (m *Manager) handler() http.Handler {
	mux := http.NewServeMux()
	handle(mux, "GET /hello", func(_ context.Context, _ struct{}) (hello, error) {
		m.applying.Lock()
		s, _, _ := m.current()
		m.applying.Unlock()
		return m.hello(s), nil
	})
	handle(mux, "PUT /configuration", func(ctx context.Context, in configuration) (struct{}, error) {
		err := m.adopt(ctx, in)
		if errors.Is(err, engine.ErrPending) {
			return struct{}{}, err // it is sent again
		}
		why := ""
		if err != nil {
			why = explain(err)
			err = errors.New(why)
		}
		m.mu.Lock()
		news := m.refused != why
		m.refused = why
		m.mu.Unlock()
		if news && why != "" {
			events.Publish("cluster-refused", "cluster", "The configuration of the other member is not in force here: "+why)
		}
		return struct{}{}, err
	})
	handle(mux, "PUT /files", func(ctx context.Context, in map[string][]byte) (struct{}, error) { return struct{}{}, m.putFiles(in) })
	handle(mux, "PUT /objects", func(_ context.Context, in map[string]objects.Entries) (struct{}, error) {
		m.engine.Objects().Import(in)
		return struct{}{}, nil
	})
	handle(mux, "PUT /guests", func(_ context.Context, in guests.State) (struct{}, error) {
		if m.Guests != nil {
			m.Guests.Import(in)
		}
		return struct{}{}, nil
	})
	handle(mux, "PUT /guest-images", func(_ context.Context, in map[string][]byte) (struct{}, error) {
		if m.Guests == nil {
			return struct{}{}, nil
		}
		return struct{}{}, m.Guests.ImportImages(in)
	})
	handle(mux, "PUT /quarantine", func(_ context.Context, in quarantine.State) (struct{}, error) {
		if m.Quarantine != nil {
			m.Quarantine.Import(in)
		}
		return struct{}{}, nil
	})
	handle(mux, "PUT /honeypot", func(_ context.Context, in decoy.State) (struct{}, error) {
		if m.Honeypot != nil {
			m.Honeypot.Import(in)
		}
		return struct{}{}, nil
	})
	handle(mux, "PUT /usage", func(_ context.Context, in map[string]int64) (struct{}, error) {
		if m.Usage != nil {
			m.Usage.Import(in)
		}
		return struct{}{}, nil
	})
	handle(mux, "PUT /behaviour", func(_ context.Context, in behaviour.State) (struct{}, error) {
		if m.Behaviour != nil {
			m.Behaviour.Import(in)
		}
		return struct{}{}, nil
	})
	handle(mux, "GET /leases", func(context.Context, struct{}) ([]byte, error) {
		b, err := os.ReadFile(m.leases)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return b, err
	})
	handle(mux, "PUT /standby", func(_ context.Context, on bool) (struct{}, error) { return struct{}{}, m.standby(on) })
	members := mux
	joining := http.NewServeMux()
	joining.HandleFunc("POST /join", func(w http.ResponseWriter, r *http.Request) {
		var in joinRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		out, err := m.admit(r.Context(), in, peer.Of(*r.TLS))
		answer(w, out, err)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.TLS != nil && joins(*r.TLS):
			joining.ServeHTTP(w, r)
		case r.TLS != nil && m.known(peer.Of(*r.TLS)): // it may have been removed since
			members.ServeHTTP(w, r)
		default:
			http.Error(w, "not a member", http.StatusForbidden)
		}
	})
}

func handle[In, Out any](mux *http.ServeMux, pattern string, f func(context.Context, In) (Out, error)) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		var in In
		if r.Method != http.MethodGet {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxMessage)).Decode(&in); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		out, err := f(r.Context(), in)
		answer(w, out, err)
	})
}

func answer(w http.ResponseWriter, out any, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func explain(err error) string {
	var ps engine.Problems
	if !errors.As(err, &ps) || len(ps) == 0 {
		return err.Error()
	}
	return strings.Join(ps[0].Path, " ") + ": " + ps[0].Message
}

func (m *Manager) hello(s stamp) hello {
	h := hello{Software: m.software, Stamp: s, Fault: m.engine.Fault(), Leads: m.Leads(), Files: map[string]string{}, Objects: map[string]time.Time{}, Failed: []string{}}
	if m.Trial != nil {
		h.Trial = m.Trial()
	}
	for n, b := range m.files() {
		h.Files[n] = hash(b)
	}
	for n, e := range m.engine.Objects().Export() {
		h.Objects[n] = e.Updated
	}
	if m.Monitors != nil {
		h.Down = m.Monitors.Results()
	}
	if m.Guests != nil {
		h.Guests = m.Guests.Digest()
		h.GuestImages = new(filled(m.Guests.ImageNames()))
	}
	if m.Quarantine != nil {
		h.Quarantine = m.Quarantine.Digest()
	}
	if m.Honeypot != nil {
		h.Honeypot = m.Honeypot.Digest()
	}
	if m.Usage != nil {
		h.Usage = m.Usage.Digest()
	}
	if m.Behaviour != nil {
		h.Behaviour = m.Behaviour.Digest()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h.Refused = m.refused
	if m.state != nil {
		h.Failed = filled(m.state.Failed)
	}
	return h
}

// ---- files that the leading member gives to the other ----

// Files with which the SSH bastion, Tailscale, ZeroTier and decryption stay the
// same to others, whichever member they run on.
const (
	DecryptFile = "decryption/" + decrypt.AuthorityFile
	// KubernetesFile has what the operators in Kubernetes clusters told.
	KubernetesFile = "kubernetes.json"
	BastionFile    = "bastion.json"
	TailscaleFile  = "tailscale/tailscaled.state"
	ZerotierSecret = "zerotier/identity.secret"
	ZerotierPublic = "zerotier/identity.public"
)

// kept are the names of files in our directory that are shared.
func kept() []string {
	return append([]string{WebCertificate, "vpn-ca.pem", "vpn-server.pem", "radius-server.pem", "openvpn-server.pem", BastionFile, TailscaleFile, ZerotierSecret, ZerotierPublic, DecryptFile, KubernetesFile, "decryption/" + decrypt.MadeFile}, central.Files...)
}

func (m *Manager) files() map[string][]byte {
	out := map[string][]byte{}
	if m.Central != nil {
		out = m.Central.Export()
	}
	for _, n := range kept() {
		if slices.Contains(central.Files, n) {
			continue
		}
		if b, err := os.ReadFile(m.path(n)); err == nil {
			out[n] = b
		}
	}
	es, _ := os.ReadDir(m.certDir)
	for _, e := range es {
		if n := e.Name(); e.Type().IsRegular() && !strings.HasPrefix(n, ".") {
			if b, err := os.ReadFile(filepath.Join(m.certDir, n)); err == nil {
				out[certPrefix+n] = b
			}
		}
	}
	return out
}

func (m *Manager) putFiles(in map[string][]byte) error {
	if m.Leads() {
		return errors.New("this member leads, so it does not take files")
	}
	certificates, web := false, false
	for n, b := range in {
		path := m.path(n)
		if c, ok := strings.CutPrefix(n, certPrefix); ok {
			if c == "" || strings.HasPrefix(c, ".") || strings.ContainsAny(c, "/\x00") {
				return fmt.Errorf("%q is not the name of a certificate", n)
			}
			path = filepath.Join(m.certDir, c)
			certificates = true
			if err := os.MkdirAll(m.certDir, 0o700); err != nil {
				return err
			}
		} else if !slices.Contains(kept(), n) {
			return fmt.Errorf("%q is not a file that members share", n)
		}
		if strings.Contains(n, "/") {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				return err
			}
		}
		if err := store.Write(path, b, 0o600); err != nil {
			return err
		}
		if f := m.Taken[n]; f != nil {
			f()
		}
		web = web || n == WebCertificate
	}
	if certificates && m.Certificates != nil {
		m.Certificates.Reload(m.engine.View())
	}
	if web {
		m.NewWebCertificate()
	}
	return nil
}

// ---- this side asks ----

func (m *Manager) client(member int, key, proto string) (*http.Client, error) {
	id, err := m.id()
	if err != nil {
		return nil, err
	}
	return &http.Client{Timeout: askTime, Transport: &http2.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return peer.Dial(ctx, id, m.address(member), key, proto)
		},
	}}, nil
}

func (m *Manager) ask(ctx context.Context, member int, method, path string, body, out any) error {
	ms := model.List(m.cluster().Members)
	if member < 0 || member >= len(ms) {
		return ErrAway
	}
	c, err := m.client(member, model.Str(ms[member].Key), protoLink)
	if err != nil {
		return err
	}
	return send(ctx, c, method, path, body, out)
}

func send(ctx context.Context, c *http.Client, method, path string, body, out any) error {
	var b bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&b).Encode(body); err != nil {
			return err
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, "https://member"+path, &b)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	w, err := c.Do(r)
	if err != nil {
		return fmt.Errorf("%w (%w)", ErrAway, errors.Unwrap(err))
	}
	defer w.Body.Close()
	if w.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(w.Body, 2000))
		return errors.New(strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(w.Body, maxMessage)).Decode(out)
}

// talk brings the other member up to date. That one does the same, so each
// only sends what it has newer.
func (m *Manager) talk(ctx context.Context) {
	self, other, c, err := m.members()
	if err != nil || self < 0 || other < 0 {
		return
	}
	name := model.List(c.Members)[other].Name
	var h hello
	if err := m.ask(ctx, other, "GET", "/hello", nil, &h); err != nil {
		slog.Debug("the other member does not answer", "error", err)
		m.mu.Lock()
		tell := !m.other.away && time.Since(m.other.last) > lostAfter && !m.other.last.IsZero()
		m.other.away = m.other.away || tell
		m.mu.Unlock()
		if tell {
			events.Publish("cluster-member-away", name, "The member "+name+" does not answer")
		}
		return
	}
	m.mu.Lock()
	back := m.other.away
	m.other = otherMember{last: time.Now(), hello: h}
	m.mu.Unlock()
	if back {
		events.Publish("cluster-member-back", name, "The member "+name+" answers again")
	}
	if m.Monitors != nil {
		m.Monitors.Adopt(h.Down)
	}
	m.applying.Lock()
	mine, cfg, v := m.current()
	if h.Stamp.Digest == mine.Digest && h.Stamp.Count > mine.Count {
		mine.Count = h.Stamp.Count
		m.note(mine)
	}
	m.applying.Unlock()
	if h.Stamp.Digest == mine.Digest {
		m.mu.Lock()
		m.refused = ""
		m.mu.Unlock()
	}
	if v.ConfirmBy == nil && newer(mine, self, h.Stamp) {
		comment := model.Str(v.Comment)
		if comment == "" {
			comment = "Change by " + v.User
		}
		if err := m.ask(ctx, other, "PUT", "/configuration", configuration{mine, self, comment, cfg, m.erased()}, nil); err != nil {
			slog.Warn("the other member did not take the configuration", "error", err)
		}
	}
	if m.Leads() && !h.Leads {
		m.sendFiles(ctx, other, h)
	}
	news := m.engine.Objects().Export()
	for n, e := range news {
		if !e.Updated.After(h.Objects[n]) {
			delete(news, n)
		}
	}
	if len(news) > 0 {
		if err := m.ask(ctx, other, "PUT", "/objects", news, nil); err != nil {
			slog.Warn("the other member did not take the objects", "error", err)
		}
	}
	if m.Guests != nil && h.Guests != m.Guests.Digest() {
		if err := m.ask(ctx, other, "PUT", "/guests", m.Guests.Export(), nil); err != nil {
			slog.Warn("the other member did not take the guests", "error", err)
		}
	}
	if m.Guests != nil && h.GuestImages != nil {
		// Somebody can have uploaded them on either member, and they never change under their name.
		missing := map[string][]byte{}
		for _, n := range m.Guests.ImageNames() {
			if b, _, err := m.Guests.Image(n); err == nil && !slices.Contains(*h.GuestImages, n) && len(missing) < 10 {
				missing[n] = b
			}
		}
		if len(missing) > 0 {
			if err := m.ask(ctx, other, "PUT", "/guest-images", missing, nil); err != nil {
				slog.Warn("the other member did not take the images for guests", "error", err)
			}
		}
	}
	// A member with an older version does not say what it knows.
	if m.Quarantine != nil && h.Quarantine != "" && h.Quarantine != m.Quarantine.Digest() {
		if err := m.ask(ctx, other, "PUT", "/quarantine", m.Quarantine.Export(), nil); err != nil {
			slog.Warn("the other member did not take the devices in quarantine", "error", err)
		}
	}
	if m.Honeypot != nil && h.Honeypot != "" && h.Honeypot != m.Honeypot.Digest() {
		if err := m.ask(ctx, other, "PUT", "/honeypot", m.Honeypot.Export(), nil); err != nil {
			slog.Warn("the other member did not take who connected to the honeypot", "error", err)
		}
	}
	if m.Usage != nil && h.Usage != "" && h.Usage != m.Usage.Digest() {
		if err := m.ask(ctx, other, "PUT", "/usage", m.Usage.Export(), nil); err != nil {
			slog.Warn("the other member did not take when policies were used", "error", err)
		}
	}
	if m.Behaviour != nil && h.Behaviour != "" {
		if mine := m.Behaviour.Digest(); mine != "" && h.Behaviour != mine {
			if err := m.ask(ctx, other, "PUT", "/behaviour", m.Behaviour.Export(), nil); err != nil {
				slog.Warn("the other member did not take what devices usually do", "error", err)
			}
		}
	}
	if len(m.engine.View().Dhcp) > 0 {
		var l []byte
		if err := m.ask(ctx, other, "GET", "/leases", nil, &l); err == nil {
			if old, err := os.ReadFile(m.path(leasesFile)); err != nil || !bytes.Equal(old, l) {
				if err := store.Write(m.path(leasesFile), l, 0o600); err != nil {
					slog.Error("cannot store the leases of the other member", "error", err)
				}
			}
		}
	}
}

func (m *Manager) sendFiles(ctx context.Context, other int, h hello) {
	news := m.files()
	for n, b := range news {
		if h.Files[n] == hash(b) {
			delete(news, n)
		}
	}
	if len(news) == 0 {
		return
	}
	if err := m.ask(ctx, other, "PUT", "/files", news, nil); err != nil {
		slog.Warn("the other member did not take the certificates and keys", "error", err)
	}
}

// Replicate sends files to the other member now, if there is one in reach.
func (m *Manager) Replicate(ctx context.Context) {
	self, other, _, err := m.members()
	if err != nil || self < 0 || other < 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	m.talk(ctx)
}

// ---- joining ----

type invitation struct {
	name, secret string
	expires      time.Time
}

// code is what an administrator carries to the second firewall.
type code struct {
	Link   string `json:"l"` // the port with the cable
	Member int    `json:"m"` // number of the member that made the code
	Key    string `json:"k"`
	Secret string `json:"s"`
}

type joinRequest struct {
	Secret   string   `json:"secret"`
	Software string   `json:"software"`
	Ports    []string `json:"ports"`
}

// Invite makes a code for a second member.
func (m *Manager) Invite(name string) (api.ClusterCode, error) {
	var out api.ClusterCode
	self, other, c, err := m.members()
	if err != nil {
		return out, err
	}
	if self < 0 {
		return out, errors.New("this firewall was removed from the cluster")
	}
	ms := model.List(c.Members)
	if ms[self].Name == name {
		return out, errors.New("this firewall has that name itself. Choose another")
	}
	if other >= 0 && ms[other].Name != name {
		return out, fmt.Errorf("a cluster has two members. Remove %s first, or use its name to replace it", ms[other].Name)
	}
	id, err := m.id()
	if err != nil {
		return out, err
	}
	x := code{Link: model.Str(c.Link), Member: self, Key: id.Fingerprint, Secret: rand.Text()}
	j, err := json.Marshal(x)
	if err != nil {
		return out, err
	}
	out = api.ClusterCode{Code: base64.RawURLEncoding.EncodeToString(j), Expires: time.Now().Add(invitationTime)}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.invite = &invitation{name, hash([]byte(x.Secret)), out.Expires}
	return out, nil
}

// admit adds the firewall with key to the cluster and returns the configuration
// for it.
func (m *Manager) admit(ctx context.Context, in joinRequest, key string) (configuration, error) {
	var out configuration
	m.mu.Lock()
	i := m.invite
	ok := i != nil && i.secret == hash([]byte(in.Secret)) && time.Now().Before(i.expires)
	m.mu.Unlock()
	if !ok {
		return out, errors.New("the code is wrong, used or too old. Make a new one")
	}
	if in.Software != m.software {
		return out, fmt.Errorf("the firewalls have different software, %s and %s. Update both to the same version first", m.software, in.Software)
	}
	c, _ := m.engine.Running()
	var missing []string
	for _, x := range c.Interfaces {
		if x.Type == api.InterfaceTypeEthernet && !slices.Contains(in.Ports, x.Name) {
			missing = append(missing, x.Name)
		}
	}
	if len(missing) > 0 {
		return out, fmt.Errorf("the second firewall has no network port named %s. Both need the same ports", strings.Join(missing, ", "))
	}
	_, err := m.engine.Change(ctx, "cluster member", i.name+" joined the cluster", 0, func(c *model.Config) error {
		if c.Cluster == nil {
			return ErrNone
		}
		ms := slices.Clone(model.List(c.Cluster.Members))
		if n := slices.IndexFunc(ms, func(x api.ClusterMember) bool { return x.Name == i.name }); n >= 0 {
			ms[n].Key = &key
		} else {
			ms = append(ms, api.ClusterMember{Name: i.name, Key: &key})
		}
		c.Cluster.Members = &ms
		return nil
	})
	if err != nil && !errors.Is(err, engine.ErrNoChanges) {
		return out, err
	}
	m.mu.Lock()
	m.invite = nil
	m.mu.Unlock()
	m.applying.Lock()
	defer m.applying.Unlock()
	s, cfg, _ := m.current()
	id, err := m.id()
	if err != nil {
		return out, err
	}
	self, _ := member(model.Cluster(cfg), id.Fingerprint)
	events.Publish("cluster-joined", i.name, "The firewall "+i.name+" joined the cluster")
	return configuration{s, self, "", cfg, nil}, nil
}

// Join makes this firewall the second member of a cluster.
func (m *Manager) Join(ctx context.Context, user, text string) error {
	if model.Clustered(m.engine.View()) {
		return errors.New("this firewall is in a cluster already. Leave that first")
	}
	if model.IsClient(m.engine.View()) || model.IsServer(m.engine.View()) {
		return errors.New("this firewall uses central management. End that first, because it gets the configuration of the cluster")
	}
	var x code
	text = strings.TrimPrefix(strings.TrimSpace(text), "cluster join ")
	b, err := base64.RawURLEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil || json.Unmarshal(b, &x) != nil || x.Key == "" || x.Link == "" || x.Member < 0 || x.Member > 1 || !ifaceName(x.Link) {
		return errors.New("this is not a code from a cluster. Copy all of it")
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	var ports []string
	for _, i := range ifs {
		ports = append(ports, i.Name)
	}
	if !slices.Contains(ports, x.Link) {
		return fmt.Errorf("this firewall has no port named %s, where the first one has the cable. Both need the same ports", x.Link)
	}
	mine := link4(1-x.Member).String() + "/30 dev " + x.Link
	batch([]string{"link set " + x.Link + " up", "addr replace " + mine})
	keep := false
	defer func() {
		if !keep {
			batch([]string{"addr del " + mine})
		}
	}()
	c, err := m.client(x.Member, x.Key, protoJoin)
	if err != nil {
		return err
	}
	var in configuration
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		err = send(ctx, c, "POST", "/join", joinRequest{x.Secret, m.software, ports}, &in)
		// The port takes a moment to come up.
		if !errors.Is(err, ErrAway) || time.Now().After(end) || ctx.Err() != nil {
			break
		}
	}
	if errors.Is(err, ErrAway) {
		return fmt.Errorf("the first firewall does not answer on %s. Check the cable. %w", x.Link, err)
	} else if err != nil {
		return err
	}
	model.Modernize(&in.Config)
	model.KeepWebPort(&in.Config)
	m.applying.Lock()
	defer m.applying.Unlock()
	_, err = m.engine.Take(ctx, user, "Joined the cluster", 0, func(c *model.Config) error {
		*c = model.Clone(in.Config)
		return nil
	})
	if err != nil {
		return fmt.Errorf("the configuration of the cluster does not work here, so remove this member on the first firewall: %w", err)
	}
	keep = true
	m.note(in.Stamp)
	return nil
}

func ifaceName(s string) bool {
	return len(s) < 16 && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == '/' || r > '~' }) && !strings.HasPrefix(s, "-")
}
