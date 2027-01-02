// Package certs requests certificates from an ACME authority such as Let's
// Encrypt, keeps them, and renews them in time. Until the first one arrives,
// a certificate made by the firewall itself stands in for it.
package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// LetsEncrypt is used when the configuration names no other authority.
const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

const (
	standInName = "Kuvryn Guard"
	// What they were called before the product had its name.
	oldStandInName = "NG Firewall"
)

// ErrNotFound is returned for a certificate that is not in the running
// configuration.
var ErrNotFound = errors.New("there is no such certificate in the running configuration")

// ErrNotRequested is returned when asked to revoke a certificate that no ACME
// authority issued.
var ErrNotRequested = errors.New("only a certificate from an ACME authority can be revoked here")

// ErrUploaded is returned when asked to renew a certificate that someone brought.
var ErrUploaded = errors.New("you uploaded this certificate, so only you can renew it. Upload the new one in its place")

// waits are the pauses after failed requests. Authorities limit how often a
// request may fail.
var waits = []time.Duration{time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour}

// settle gives a new configuration time to work before a request needs it.
const settle = 3 * time.Second

// longest is how long a request may take. Some DNS providers need twenty minutes
// to show a new record.
const longest = 40 * time.Minute

// Issuer gets a certificate. It returns the chain and the key as PEM.
type Issuer interface {
	Obtain(ctx context.Context, r Request) ([]byte, error)
	// RenewNow asks the authority whether leaf should be replaced already.
	RenewNow(ctx context.Context, r Request, leaf *x509.Certificate) bool
	// Revoke tells the authority that the certificate in chain is not to be trusted.
	Revoke(ctx context.Context, r Request, chain []byte) error
}

// Request is everything needed to get one certificate.
type Request struct {
	ID   string // see model.CertificateID
	Acme api.Acme
	Cert api.Certificate
	// Authority is the name of the authority, or empty for the one in Acme of the
	// configuration.
	Authority string
	// By is the own authority that signs it, without ACME.
	By      *api.CertificateAuthority
	ends    time.Time // of By
	Account *api.DnsAccount
	Old     *x509.Certificate // to replace, or nil
}

func (r Request) directory() string {
	if d := model.Str(r.Acme.Directory); d != "" {
		return d
	}
	return LetsEncrypt
}

func (r Request) same(o Request) bool {
	token := func(r Request) string {
		if r.Account == nil {
			return ""
		}
		a := r.Account
		alg := ""
		if a.KeyAlgorithm != nil {
			alg = string(*a.KeyAlgorithm)
		}
		out := []string{a.Provider, model.Str(a.Token), model.Str(a.Server), model.Str(a.KeyName), alg}
		for _, s := range model.Items(a.Settings) {
			out = append(out, s.Name, model.Str(s.Value), model.Str(s.Secret))
		}
		return strings.Join(out, "\x00")
	}
	return r.ID == o.ID && r.Cert.Challenge == o.Cert.Challenge && model.Str(r.Cert.Zone) == model.Str(o.Cert.Zone) &&
		model.Str(r.Acme.Email) == model.Str(o.Acme.Email) &&
		model.Str(r.Acme.ExternalKeyId) == model.Str(o.Acme.ExternalKeyId) && model.Str(r.Acme.ExternalKey) == model.Str(o.Acme.ExternalKey) && token(r) == token(o)
}

// attempts is kept on disk, so that a restart does not repeat requests that
// just failed.
type attempts struct {
	Failures int       `json:"failures"`
	Next     time.Time `json:"next"`
	Error    string    `json:"error,omitempty"`
	// Warned is the last of warnings that was given.
	Warned int `json:"warned,omitempty"`
}

// warnings are the days before the end of an uploaded certificate on which to
// remind the administrator.
var warnings = []int{30, 7, 1}

type item struct {
	req     Request
	path    string
	leaf    *x509.Certificate
	pair    *tls.Certificate
	tries   attempts
	asked   time.Time // when the authority was last asked about renewal
	early   bool      // the authority or a person wants it renewed now
	working bool
	again   bool // asked for while a request was on its way
}

// brought says whether a person renews it.
func (i *item) brought() bool { return model.Brought(i.req.Cert) }

func (i *item) standIn() bool {
	return i.req.Cert.Challenge != model.FromUpload && i.leaf.Issuer.CommonName == i.leaf.Subject.CommonName && (i.leaf.Subject.CommonName == standInName || i.leaf.Subject.CommonName == oldStandInName)
}

// last says whether it ends with its own authority, so that a new one would too.
func (i *item) last() bool {
	return i.req.By != nil && !i.req.ends.After(i.leaf.NotAfter)
}

// renewAt leaves a third of the lifetime for renewing.
func (i *item) renewAt() time.Time {
	if i.standIn() || i.early {
		return time.Time{}
	}
	if i.last() {
		return i.leaf.NotAfter
	}
	return i.leaf.NotBefore.Add(i.leaf.NotAfter.Sub(i.leaf.NotBefore) * 2 / 3)
}

func (i *item) due() time.Time {
	if at := i.renewAt(); at.After(i.tries.Next) {
		return at
	}
	return i.tries.Next
}

// Manager keeps the certificates of the running configuration.
type Manager struct {
	dir      string
	issuer   Issuer
	onChange func()
	// Active says whether this firewall requests certificates. In a cluster only
	// one member does. Nil means yes.
	Active func() bool

	mu    sync.Mutex
	items map[string]*item // by name
	start time.Time        // no request before this
	// webName is the certificate chosen for the web interface.
	webName string
	web     atomic.Pointer[tls.Certificate]
	wake    chan struct{}
}

// New keeps certificates in dir. onChange runs after one was replaced.
func New(dir string, issuer Issuer, onChange func()) *Manager {
	return &Manager{dir: dir, issuer: issuer, onChange: onChange, items: map[string]*item{}, wake: make(chan struct{}, 1)}
}

func requests(c model.Config) []Request {
	var out []Request
	accounts := model.Items(c.DnsAccounts)
	for _, x := range model.Items(c.Certificates) {
		r := Request{ID: model.CertificateID(c, x), Cert: x, Acme: model.AcmeOf(c, x), Authority: model.Str(x.Authority)}
		if a, ok := model.AuthorityNamed(c, r.Authority); ok && x.Challenge == model.FromOwn {
			r.By = &a
			if by, err := model.Authority(a); err == nil {
				r.ends = by.Leaf.NotAfter
			}
		}
		if i := slices.IndexFunc(accounts, func(a api.DnsAccount) bool { return a.Name == model.Str(x.DnsAccount) }); i >= 0 && x.Challenge == "dns" {
			r.Account = &accounts[i]
		}
		out = append(out, r)
	}
	return out
}

func (m *Manager) load(r Request) (*item, error) {
	path := filepath.Join(m.dir, r.ID+".pem")
	i := &item{req: r, path: path}
	b, err := os.ReadFile(path)
	if err == nil {
		err = i.parse(b)
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && model.Requested(r.Cert) {
			slog.Warn("a certificate is unreadable and will be requested again", "certificate", r.Cert.Name, "error", err)
		}
		b, err = made(r)
		if err != nil {
			return nil, err
		}
		if err := errors.Join(os.MkdirAll(m.dir, 0o700), store.Write(path, b, 0o600)); err != nil {
			return nil, err
		}
		if err := i.parse(b); err != nil {
			return nil, err
		}
	}
	_ = store.ReadJSON(i.triesPath(), &i.tries)
	return i, nil
}

// made returns what can be had without asking anyone: the certificate itself, or
// one that stands in for it.
func made(r Request) ([]byte, error) {
	switch x := r.Cert; {
	case x.Challenge == model.FromUpload, x.Challenge == model.FromRequest && model.Str(x.Chain) != "":
		c, err := model.Pair(model.Str(x.Chain), model.Str(x.Key))
		if err != nil {
			return nil, err
		}
		return model.PairPEM(c)
	case x.Challenge == model.FromOwn, x.Challenge == model.FromSelf:
		return sign(r)
	}
	return SelfSigned(standInName, r.Cert.Domains)
}

func sign(r Request) ([]byte, error) {
	if r.Cert.Challenge == model.FromSelf {
		return model.SignCertificate(r.Cert, nil)
	}
	if r.By == nil {
		return nil, errors.New("there is no such authority")
	}
	by, err := model.Authority(*r.By)
	if err != nil {
		return nil, err
	}
	return model.SignCertificate(r.Cert, by)
}

func (i *item) triesPath() string { return strings.TrimSuffix(i.path, ".pem") + ".json" }

func (i *item) parse(b []byte) error {
	pair, err := tls.X509KeyPair(b, b)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	pair.Leaf = leaf
	i.pair, i.leaf = &pair, leaf
	return nil
}

// Prepare makes sure that each certificate in c has a file to use. It does not
// request anything.
func (m *Manager) Prepare(c model.Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range requests(c) {
		if _, err := m.load(r); err != nil {
			return fmt.Errorf("certificate %s: %w", r.Cert.Name, err)
		}
	}
	return nil
}

// Running sets the certificates of the configuration that came into force.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := map[string]*item{}
	for _, r := range requests(c) {
		old := m.items[r.Cert.Name]
		if old != nil && old.req.ID == r.ID {
			if !old.req.same(r) {
				old.tries = attempts{} // a changed setting may solve the problem
				old.again = old.working
			}
			old.req = r
			next[r.Cert.Name] = old
			continue
		}
		i, err := m.load(r)
		if err != nil {
			slog.Error("a certificate cannot be kept", "certificate", r.Cert.Name, "error", err)
			continue
		}
		next[r.Cert.Name] = i
	}
	m.items = next
	m.start = time.Now().Add(settle)
	m.webName = model.Str(c.System.Certificate)
	m.setWeb()
	m.poke()
}

// Reload reads all certificates again, after another program wrote them.
func (m *Manager) Reload(c model.Config) {
	m.mu.Lock()
	clear(m.items)
	m.mu.Unlock()
	m.Running(c)
	m.onChange()
}

func (m *Manager) setWeb() {
	if i := m.items[m.webName]; i != nil && !i.standIn() {
		m.web.Store(i.pair)
	} else {
		m.web.Store(nil)
	}
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Wake makes Run look at Active again.
func (m *Manager) Wake() { m.poke() }

// Web returns the certificate chosen for the web interface, or nil while
// there is none from an authority.
func (m *Manager) Web() *tls.Certificate { return m.web.Load() }

// Issued returns the certificate with this name, or nil while there is none from
// an authority.
func (m *Manager) Issued(name string) *tls.Certificate {
	m.mu.Lock()
	defer m.mu.Unlock()
	if i := m.items[name]; i != nil && !i.standIn() {
		return i.pair
	}
	return nil
}

// Renew requests a certificate again now.
func (m *Manager) Renew(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.items[name]
	if i == nil {
		return ErrNotFound
	}
	if i.brought() {
		return ErrUploaded
	}
	i.early, i.tries.Next = true, time.Time{}
	i.again = i.working
	m.poke()
	return nil
}

// Revoke tells the authority that a certificate must not be trusted any more, and
// then requests a new one.
func (m *Manager) Revoke(ctx context.Context, name string) error {
	m.mu.Lock()
	i := m.items[name]
	if i == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	if !model.Requested(i.req.Cert) || i.standIn() {
		m.mu.Unlock()
		return ErrNotRequested
	}
	r := i.req
	b, err := os.ReadFile(i.path)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := m.issuer.Revoke(ctx, r, b); err != nil {
		return err
	}
	slog.Warn("a certificate was revoked", "certificate", name)
	return m.Renew(name)
}

// All returns every certificate that is not a stand-in, with its key as PEM.
func (m *Manager) All() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out [][]byte
	for _, name := range slices.Sorted(maps.Keys(m.items)) {
		if i := m.items[name]; !i.standIn() {
			if b, err := os.ReadFile(i.path); err == nil {
				out = append(out, b)
			}
		}
	}
	return out
}

// Status describes the certificates in the order of c.
func (m *Manager) Status(c model.Config) []api.CertificateStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.CertificateStatus{}
	for _, x := range model.Items(c.Certificates) {
		i := m.items[x.Name]
		if i == nil {
			continue
		}
		s := api.CertificateStatus{Name: x.Name, Domains: x.Domains, State: "valid", Expires: model.Ptr(i.leaf.NotAfter)}
		if i.standIn() {
			s.State, s.SelfSigned = "waiting", model.Ptr(true)
		} else {
			s.Issuer = model.Ptr(strings.TrimSpace(strings.Join(i.leaf.Issuer.Organization, " ") + " " + i.leaf.Issuer.CommonName))
			if time.Now().After(i.leaf.NotAfter) {
				s.State = "expired"
			}
		}
		if i.brought() {
			s.Uploaded = model.Ptr(true)
			if !i.standIn() {
				s.Domains = append([]string{}, model.LeafNames(i.leaf)...)
			}
			out = append(out, s)
			continue
		}
		if i.tries.Error != "" {
			s.State, s.Error = "failed", model.Ptr(i.tries.Error)
		}
		if i.working || i.early {
			s.State = "requesting"
		} else {
			s.Next = model.Ptr(i.due())
			if s.Next.Before(time.Now()) {
				s.Next = nil
			}
		}
		out = append(out, s)
	}
	return out
}

// Run requests and renews certificates until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.prune()
	for {
		wait := time.Hour
		for {
			i, r, next := m.nextDue()
			if i == nil {
				wait = min(wait, max(next, time.Second))
				break
			}
			m.request(ctx, i, r)
			if ctx.Err() != nil {
				return
			}
		}
		m.askAuthority(ctx)
		m.warn()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-m.wake:
			t.Stop()
		}
	}
}

// nextDue returns a certificate to request now, or how long there is none.
func (m *Manager) nextDue() (*item, Request, time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := time.Hour
	if m.Active != nil && !m.Active() {
		return nil, Request{}, time.Minute
	}
	for _, i := range m.items {
		if i.brought() {
			continue
		}
		d := max(time.Until(i.due()), time.Until(m.start))
		if d <= 0 {
			i.working = true
			r := i.req
			if !i.standIn() {
				r.Old = i.leaf
			}
			return i, r, 0
		}
		next = min(next, d)
	}
	return nil, Request{}, next
}

func (m *Manager) request(ctx context.Context, i *item, r Request) {
	local := !model.Requested(r.Cert)
	slog.Info("requesting a certificate", "certificate", r.Cert.Name, "domains", r.Cert.Domains)
	limit, cancel := context.WithTimeout(ctx, longest)
	var b []byte
	var err error
	if local {
		b, err = sign(r)
	} else {
		b, err = m.issuer.Obtain(limit, r)
	}
	cancel()
	if ctx.Err() != nil {
		return // the service stops, so this says nothing about the request
	}
	m.mu.Lock()
	if err == nil {
		// Write before use, so that a restart finds the same certificate.
		if err = i.parse(b); err == nil {
			err = store.Write(i.path, b, 0o600)
		}
	}
	i.working, i.early = false, false
	if err != nil {
		pause := waits[min(i.tries.Failures, len(waits)-1)]
		i.tries = attempts{Failures: i.tries.Failures + 1, Next: time.Now().Add(pause), Error: err.Error()}
		slog.Error("the certificate request failed", "certificate", r.Cert.Name, "error", err, "next", i.tries.Next)
		if i.again {
			// The problem may be solved since that request began.
			i.early, i.tries.Next = true, time.Time{}
		}
	} else {
		i.tries = attempts{}
		slog.Info("certificate received", "certificate", r.Cert.Name, "expires", i.leaf.NotAfter)
	}
	i.again = false
	if err := store.WriteJSON(i.triesPath(), i.tries); err != nil {
		slog.Error("cannot store the state of a certificate", "error", err)
	}
	m.setWeb()
	failures := i.tries.Failures
	m.mu.Unlock()
	if err == nil {
		m.onChange()
		events.Publish("certificate-received", r.Cert.Name, fmt.Sprintf("The certificate %s was issued for %s", r.Cert.Name, strings.Join(r.Cert.Domains, ", ")))
	} else if failures == 3 {
		// One failure often solves itself, and later ones say nothing new.
		events.Publish("certificate-failed", r.Cert.Name, fmt.Sprintf("The certificate %s cannot be requested: %v", r.Cert.Name, err))
	}
}

// warn reminds of uploaded certificates that end soon, because nothing renews them.
func (m *Manager) warn() {
	if m.Active != nil && !m.Active() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, i := range m.items {
		if !i.brought() && !i.last() || i.standIn() {
			continue
		}
		left := time.Until(i.leaf.NotAfter)
		n := 0 // how many warnings are due
		for _, d := range warnings {
			if left < time.Duration(d)*24*time.Hour {
				n++
			}
		}
		if left <= 0 {
			n++
		}
		if n <= i.tries.Warned {
			continue
		}
		i.tries.Warned = n
		if err := store.WriteJSON(i.triesPath(), i.tries); err != nil {
			slog.Error("cannot store the state of a certificate", "error", err)
		}
		says := "ends on " + i.leaf.NotAfter.Local().Format("2 January 2006")
		if left <= 0 {
			says = "has expired"
		}
		todo := "You uploaded it, so upload a new one in its place"
		if i.req.By != nil {
			todo = "So does its authority " + i.req.By.Name + ", so make a new authority"
		} else if i.req.Cert.Challenge == model.FromRequest {
			todo = "Get a new one from your company and enter it in its place"
		}
		events.Publish("certificate-expires", name, fmt.Sprintf("The certificate %s %s. %s", name, says, todo))
	}
}

// askAuthority finds certificates that the authority wants replaced early,
// such as after a mistake on its side.
func (m *Manager) askAuthority(ctx context.Context) {
	if m.Active != nil && !m.Active() {
		return
	}
	type question struct {
		item *item
		req  Request
		leaf *x509.Certificate
	}
	m.mu.Lock()
	var ask []question
	for _, i := range m.items {
		if !i.standIn() && model.Requested(i.req.Cert) && i.tries.Error == "" && time.Since(i.asked) > 6*time.Hour {
			i.asked = time.Now()
			ask = append(ask, question{i, i.req, i.leaf})
		}
	}
	m.mu.Unlock()
	for _, q := range ask {
		limit, cancel := context.WithTimeout(ctx, time.Minute)
		if m.issuer.RenewNow(limit, q.req, q.leaf) {
			m.mu.Lock()
			// The answer says nothing about a certificate that came since.
			q.item.early = q.item.early || q.item.leaf == q.leaf
			m.mu.Unlock()
			m.poke()
		}
		cancel()
	}
}

// prune removes certificates that expired and that nothing uses.
func (m *Manager) prune() {
	m.mu.Lock()
	defer m.mu.Unlock()
	used := map[string]bool{}
	for _, i := range m.items {
		used[i.path] = true
	}
	files, _ := filepath.Glob(filepath.Join(m.dir, "*.pem"))
	for _, f := range files {
		var i item
		if b, err := os.ReadFile(f); used[f] || err != nil || i.parse(b) == nil && !i.standIn() && time.Now().Before(i.leaf.NotAfter) {
			continue
		}
		_ = os.Remove(f)
		_ = os.Remove(strings.TrimSuffix(f, ".pem") + ".json")
	}
}

// SelfSigned makes a certificate for names, valid for ten years.
func SelfSigned(commonName string, names []string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	k, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k})...), nil
}

// StandIn says whether b, a file of the manager, only stands in for a certificate.
func StandIn(b []byte) bool {
	var i item
	return i.parse(b) != nil || i.standIn()
}
