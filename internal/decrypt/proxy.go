package decrypt

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"
	"github.com/azrtydxb/Kuvryn-Guard/internal/filetype"
	"github.com/azrtydxb/Kuvryn-Guard/internal/malware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

const (
	// helloWithin is how long to wait for a client that says nothing. Then it
	// may be a protocol where the server speaks first.
	helloWithin     = 3 * time.Second
	handshakeWithin = 15 * time.Second
	learnedFor      = 24 * time.Hour
	maxLearned      = 10_000
	// An app that checks the certificate itself closes the connection at once
	// and says nothing. Browsers do that too now and then, so it has to happen
	// a few times.
	silentWithin  = 2 * time.Second
	silentRefusal = 3
	// halfOpenFor is how long one side may go on after the other is done.
	halfOpenFor = time.Hour
	maxOpen     = 16_384
	bufferSize  = 32 << 10
	maxReports  = 4096
)

const (
	reasonNotTLS     = "it is not encrypted with TLS"
	reasonHost       = "the site is an exception"
	reasonKnown      = "the service is known to refuse decryption"
	reasonEV         = "the site has an extended validation certificate"
	reasonRefused    = "the app does not accept the certificate of this firewall"
	reasonClient     = "the server asks for a certificate of the device"
	reasonHandshake  = "the server and this firewall have no way of encryption in common"
	reasonLeft       = "the device ended the connection before it was encrypted"
	reasonUntrusted  = "the certificate of the server is not trusted"
	reasonNoAnswer   = "the server does not answer"
	reasonExpired    = "the certificate of the server has expired or is not valid yet"
	reasonName       = "the certificate of the server is for another name"
	reasonIncomplete = "the server does not send all of its certificates, so nobody can tell whether to trust it"
	reasonAiOnly     = "only the AI gateway may use AI services here"
	reasonWebsite    = "the web filter blocks it: "
	reasonNoCert     = "this firewall does not have the certificate of the server"
)

// refusal says what is left alone: a server for one device, because an app there
// refused, or for all of them, because of the server itself. That holds only for
// the address of the server. A device can ask a server of its own for any name.
type refusal struct{ source, address, host string }

type learned struct {
	reason string
	until  time.Time
	silent int // refusals so far, when that is not certain yet
}

type rendezvous struct{ from, to netip.AddrPort }

// Proxy decrypts the connections that the firewall rules send to it.
type Proxy struct {
	settings  atomic.Pointer[chooser]
	judges    *websites.Judges
	issuer    atomic.Pointer[issuer] // devices trust this one
	untrusted *issuer                // nobody trusts this one
	own       atomic.Pointer[ownCertificates]
	roots     *x509.CertPool
	buffers   sync.Pool
	scanner   *malware.Scanner
	slots     chan struct{}

	open                                atomic.Int64
	decrypted, checked, passed, stopped atomic.Int64

	mu      sync.Mutex
	learned map[refusal]learned
	seen    map[examined]verdict
	waiting map[rendezvous]chan *net.TCPConn
	reports chan Report

	// These differ in tests, which have no firewall rules.
	original func(*net.TCPConn) (netip.AddrPort, error)
	answers  func(from, to netip.AddrPort) (ctmark.Marks, error)
	dialAs   func(ctx context.Context, from netip.Addr, to netip.AddrPort, mark uint32) (*net.TCPConn, error)
	through  func(ctx context.Context, from, to netip.AddrPort, mark uint32) (client, server *net.TCPConn, err error)
}

// New creates a proxy with the authority in PEM format.
func New(s Settings, authority []byte) (*Proxy, error) {
	p := &Proxy{
		judges: websites.NewJudges(websites.Dir),
		slots:  make(chan struct{}, maxOpen), learned: map[refusal]learned{}, waiting: map[rendezvous]chan *net.TCPConn{},
		reports: make(chan Report, maxReports), original: originalDest,
		answers: ctmark.OfAnswers, dialAs: dialAs, seen: map[examined]verdict{}, scanner: malware.New(malware.Settings{}),
	}
	p.buffers.New = func() any { b := make([]byte, bufferSize); return &b }
	p.through = p.kernel
	if err := p.Sign(authority); err != nil {
		return nil, err
	}
	// Where the certificate of a server is not in order, the client gets one
	// from an authority that it cannot know, so it warns or refuses as it
	// would without us.
	b, err := NewAuthority("untrusted server")
	if err != nil {
		return nil, err
	}
	if p.untrusted, err = newIssuer(b); err != nil {
		return nil, err
	}
	if p.roots, err = x509.SystemCertPool(); err != nil {
		return nil, err
	}
	p.Configure(s)
	return p, nil
}

// Sign makes authority, in PEM format, sign for connections from now on.
func (p *Proxy) Sign(authority []byte) error {
	if i := p.issuer.Load(); i != nil && bytes.Equal(i.from, authority) {
		return nil
	}
	i, err := newIssuer(authority)
	if err == nil {
		p.issuer.Store(i)
	}
	return err
}

// Configure changes the settings for new connections.
func (p *Proxy) Configure(s Settings) {
	if s.Scan != nil {
		p.scanner.Configure(*s.Scan)
	}
	p.judges.Use(s.WebFilters)
	p.settings.Store(newChooser(s))
}

// Way is how to treat a connection, by the port where it arrives. The app can
// change that.
type Way struct {
	// Mark tells the rules how to inspect what was decrypted. It is only known
	// here for connections of the first two ports, and Tls is empty for those
	// that stay as they are.
	Mark uint32
	Tls  api.PolicyTls
	Scan api.AntivirusMode
}

// Accept serves clients that arrive at l until it is closed.
func (p *Proxy) Accept(l net.Listener, as Way) error {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		} else if err != nil {
			// Such as no more file descriptors.
			slog.Warn("cannot accept a connection", "error", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		p.slots <- struct{}{}
		go func() {
			defer func() { <-p.slots }()
			p.open.Add(1)
			defer p.open.Add(-1)
			p.serve(c.(*net.TCPConn), as)
		}()
	}
}

// AcceptClear takes the connections of the client's half and hands them to who
// waits for them.
func (p *Proxy) AcceptClear(l *net.TCPListener) error {
	for {
		c, err := l.AcceptTCP()
		if errors.Is(err, net.ErrClosed) {
			return nil
		} else if err != nil {
			slog.Warn("cannot accept a connection", "error", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			k := rendezvous{unmap(c.RemoteAddr()), unmap(c.LocalAddr())}
			select {
			case p.meet(k) <- c:
			case <-time.After(connectWithin):
				_ = c.Close()
				p.forget(k)
			}
		}()
	}
}

func (p *Proxy) meet(k rendezvous) chan *net.TCPConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	ch := p.waiting[k]
	if ch == nil {
		ch = make(chan *net.TCPConn)
		p.waiting[k] = ch
	}
	return ch
}

func (p *Proxy) forget(k rendezvous) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.waiting, k)
}

// kernel makes a connection through the firewall rules, and returns both ends.
func (p *Proxy) kernel(ctx context.Context, from, to netip.AddrPort, mark uint32) (*net.TCPConn, *net.TCPConn, error) {
	a, err := dialClear(ctx, from, to, mark)
	if err != nil {
		return nil, nil, err
	}
	k := rendezvous{unmap(a.LocalAddr()), to}
	defer p.forget(k)
	select {
	case b := <-p.meet(k):
		return a, b, nil
	case <-time.After(connectWithin):
		_ = a.Close()
		return nil, nil, errors.New("the two halves of the proxy do not reach each other")
	}
}

// replayed gives back what was already read from a connection.
type replayed struct {
	*net.TCPConn
	first *bytes.Reader
	last  []byte // the end of what was read
}

func (r *replayed) Read(b []byte) (int, error) {
	if r.first.Len() > 0 {
		return r.first.Read(b)
	}
	n, err := r.TCPConn.Read(b)
	r.last = append(r.last, b[max(0, n-alertSize):n]...)
	r.last = append(r.last[:0], r.last[max(0, len(r.last)-alertSize):]...)
	return n, err
}

const alertSize = 7

// alerted reports whether the last that was read is an alert in the clear.
// OpenSSL refuses a certificate that way, also where TLS 1.3 wants it encrypted.
func (r *replayed) alerted() bool {
	return len(r.last) == alertSize && bytes.HasPrefix(r.last, []byte{21, 3}) && bytes.Equal(r.last[3:6], []byte{0, 2, 2})
}

// server is an encrypted connection to a server.
type server struct {
	*tls.Conn
	leaf    *x509.Certificate
	trusted bool
}

// connect makes an encrypted connection to a server, or says why the client
// has to do that itself.
func (p *Proxy) connect(ctx context.Context, raw net.Conn, h hello) (*server, string) {
	s := &server{}
	asked := false
	cfg := &tls.Config{
		ServerName: h.name, NextProtos: h.protocols, MinVersion: tls.VersionTLS12,
		// The certificate is checked here. Whether its name is the right one,
		// the client sees for itself, because it gets the same names.
		InsecureSkipVerify: true, //nolint:gosec
		VerifyConnection: func(st tls.ConnectionState) error {
			s.leaf = st.PeerCertificates[0]
			between := x509.NewCertPool()
			for _, c := range st.PeerCertificates[1:] {
				between.AddCert(c)
			}
			_, err := s.leaf.Verify(x509.VerifyOptions{Roots: p.roots, Intermediates: between})
			s.trusted = err == nil
			return nil
		},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			asked = true
			return &tls.Certificate{}, nil
		},
	}
	s.Conn = tls.Client(raw, cfg)
	ctx, cancel := context.WithTimeout(ctx, handshakeWithin)
	defer cancel()
	err := s.HandshakeContext(ctx)
	switch {
	case asked:
		return nil, reasonClient
	case err != nil:
		return nil, reasonHandshake
	}
	return s, ""
}

func (p *Proxy) serve(c *net.TCPConn, as Way) {
	defer c.Close()
	mark, mode, scan := as.Mark, as.Tls, as.Scan
	marked := mode == api.PolicyTlsOpen && scan == "" // the port tells the mark
	set := p.settings.Load()
	from, to := unmap(c.RemoteAddr()), unmap(c.LocalAddr())
	visitor := mode == api.PolicyTlsOwnServers
	var err error
	if visitor {
		// The rules leave the address of the server, which is another than the
		// visitor knows when it is behind a port forward.
		if int(to.Port()) == set.Servers {
			return
		}
	} else if to, err = p.original(c); err != nil || to == unmap(c.LocalAddr()) {
		return
	}
	ctx := context.Background()
	var m ctmark.Marks
	if set.WayMask|set.TagMask != 0 || len(set.Policies) > 0 || !marked {
		// By the answers, because the proxy for devices can have a connection
		// with the same addresses and ports as one of the device itself.
		m, err = p.answers(unmap(c.LocalAddr()), from)
		if err != nil {
			// Without them the connection could leave the wrong way, or go
			// where no policy allows.
			slog.Error("the policy of a connection is unknown, so it is refused", "error", err)
			_ = c.SetLinger(0)
			return
		}
	}
	if !marked {
		mark = m.Mark & set.ModeMask
	}
	report := Report{Source: from.Addr().String(), SourcePort: int(from.Port()), Dest: to.Addr().String(), DestPort: int(to.Port())}

	_ = c.SetReadDeadline(time.Now().Add(helloWithin))
	h, first, err := readHello(c)
	if err != nil && !errors.Is(err, errNotTLS) && !errors.Is(err, errShort) {
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			return // the client left
		}
	}
	var chosen *Policy
	var files filetype.List
	website, isWeb := h.name, err == nil
	if set.catalog != nil && !visitor {
		// Only a policy that depends on the app or the website is worth waiting for.
		candidates := set.candidates(m)
		var found apps.Result
		found, first = set.app(c, first, to.Port(), len(candidates) > 0 && set.Policies[candidates[0]].asksFirst())
		report.App = found.App
		if err != nil { // a request that is not encrypted names its website too
			website, isWeb = found.Host, found.App == "web"
		}
		if len(candidates) > 0 {
			chosen = choose(set, candidates, report.App)
			report.Decision = &Decision{Policy: chosen.Name, Action: chosen.Action, Log: chosen.Log}
			chosen.learn(ctx, from.Addr())
			mark, mode, scan, files = chosen.Mark, chosen.Tls, chosen.Scan, chosen.Files
		}
	}
	_ = c.SetReadDeadline(time.Time{})
	client := &replayed{TCPConn: c, first: bytes.NewReader(first)}
	host := strings.ToLower(strings.TrimSuffix(h.name, "."))
	report.Host = host
	if host == "" {
		host = to.Addr().String()
	}

	if chosen != nil && chosen.Action != api.PolicyActionAllow {
		p.report(report)
		_ = c.SetLinger(0)
		return
	}
	if chosen != nil && chosen.WebFilter != "" {
		if blocked, why := p.judges.Named(chosen.WebFilter, website, isWeb); blocked {
			report.Host = websites.Clean(website)
			report.Result, report.Reason = api.DecryptionResultStopped, reasonWebsite+why
			report.Decision.Log = true
			p.report(report)
			_ = c.SetLinger(0)
			return
		}
	}
	if set.forbidden(chosen, report.App, host) {
		report.Result, report.Reason = api.DecryptionResultStopped, reasonAiOnly
		p.report(report)
		_ = c.SetLinger(0)
		return
	}
	reads := scan != "" || len(files) > 0
	if reads && err != nil {
		mode = "" // a web connection that is not encrypted, which is no surprise
	}
	change := set.rewrites(chosen, host, m)
	if change != nil && err == nil {
		mode = api.PolicyTlsOpen // whatever the policy does with others
		change.source, change.gateway = from.Addr().String(), set.gateway
	}
	closed := mode == "" // stays as it is, and nobody asked for more
	// look reads the files that a connection brings, if that can be read.
	look := func(readable, encrypted bool) *malware.Session {
		if !reads || !readable {
			return nil
		}
		return p.scanner.Session(host, encrypted, malware.Look{Scan: scan != "", Block: scan == api.AntivirusModeBlock, Files: files}, func(f malware.Finding) {
			r := report
			r.Found, r.Decision, r.Result, r.Reason = &f, nil, "", ""
			p.report(r)
		})
	}

	pass := "" // why the connection is left alone
	fail := "" // why it cannot be decrypted
	var s *server
	switch {
	case closed:
	case err != nil:
		pass = reasonNotTLS
	case covers(set.ExceptHosts, host):
		pass = reasonHost
	case mode == api.PolicyTlsCheck, visitor:
	case !set.DecryptAll && covers(refusing, host) && !change.insists(host):
		pass, change = reasonKnown, nil
	default:
		switch why := p.refused(report.Source, report.Dest, host); {
		case why == reasonEV:
			if !set.DecryptAll {
				pass = why
			}
		case !set.StopOnFailure:
			fail = why
		}
	}

	way := set.way(m, chosen)
	dial := func() *net.TCPConn {
		if visitor {
			up, err := p.dialAs(ctx, from.Addr(), to, way)
			if err != nil {
				report.Reason = reasonNoAnswer
				p.report(report)
				_ = c.SetLinger(0)
				return nil
			}
			report.Via = towards(to)
			return up
		}
		up, err := dialWay(ctx, to, way)
		if err != nil {
			report.Reason = reasonNoAnswer
			p.report(report)
			_ = c.SetLinger(0) // the client sees a refusal, not an empty answer
			return nil
		}
		report.Via = unmap(up.LocalAddr()).Addr().String()
		return up.(*net.TCPConn)
	}
	up := dial()
	if up == nil {
		return
	}
	if mode == api.PolicyTlsCheck {
		bad := ""
		if pass == "" {
			var used bool
			if bad, fail, used = p.examine(ctx, up, to, h); used {
				_ = up.Close()
				if bad == "" && (fail == "" || !set.StopOnFailure) {
					if up = dial(); up == nil {
						return
					}
				}
			}
		}
		defer up.Close()
		report.Result, report.Reason = api.DecryptionResultChecked, bad+pass+fail
		switch {
		case bad != "" || fail != "" && set.StopOnFailure:
			report.Result = api.DecryptionResultStopped
			p.report(report)
			_ = c.SetLinger(0)
			return
		case pass+fail != "":
			report.Result = api.DecryptionResultPassed
		}
		p.report(report)
		p.join(ctx, client, up, from, to, mark, nil)
		return
	}
	var cert *tls.Certificate // of our own server
	if pass == "" && fail == "" && !closed {
		var why string
		if reads && slices.Contains(h.protocols, "http/1.1") {
			h.protocols = []string{"http/1.1"} // the scanner reads no other
		}
		s, why = p.connect(ctx, up, h)
		if why != "" {
			fail = why
			if !set.StopOnFailure {
				p.learn(report.Dest, host, why)
			}
		} else if visitor {
			if cert = p.ownFor(host, s.leaf); cert == nil {
				fail = reasonNoCert
			}
		} else if change == nil && !set.DecryptAll && s.trusted && isExtendedValidation(s.leaf, host) {
			pass = reasonEV
			p.learn(report.Dest, host, reasonEV)
		}
		if pass != "" || fail != "" {
			// The client makes its own connection instead.
			_ = up.Close()
			s = nil
			if fail == "" || !set.StopOnFailure {
				if up = dial(); up == nil {
					return
				}
			}
		}
	}
	defer up.Close()

	if s == nil {
		if !closed {
			report.Result, report.Reason = api.DecryptionResultPassed, pass+fail
		}
		if fail != "" && set.StopOnFailure {
			report.Result = api.DecryptionResultStopped
			p.report(report)
			_ = c.SetLinger(0)
			return
		}
		if visitor {
			from, to, report.Inside = set.inside(from, to)
		}
		p.report(report)
		p.join(ctx, client, up, from, to, mark, look(err != nil, false))
		return
	}

	if cert == nil {
		maker := p.issuer.Load()
		if !s.trusted {
			maker = p.untrusted
		}
		if cert, err = maker.certificate(s.leaf); err != nil {
			slog.Error("cannot make a certificate", "host", host, "error", err)
			return
		}
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true}
	if n := s.ConnectionState().NegotiatedProtocol; n != "" {
		cfg.NextProtos = []string{n}
	}
	t := tls.Server(client, cfg)
	hctx, cancel := context.WithTimeout(ctx, handshakeWithin)
	err = t.HandshakeContext(hctx)
	cancel()
	if err != nil {
		refused := saysNo(err) || client.alerted()
		// A client that refuses a certificate in disorder is right.
		learns := s.trusted && !set.StopOnFailure && !visitor
		if learns {
			p.refuses(report.Source, host, refused)
		}
		report.Result = api.DecryptionResultStopped
		switch {
		case !s.trusted && !visitor:
			report.Reason = reasonUntrusted
		case refused:
			report.Reason = reasonRefused
		default:
			report.Reason = reasonLeft
		}
		p.report(report)
		return
	}
	report.Result = api.DecryptionResultDecrypted
	if visitor {
		from, to, report.Inside = set.inside(from, to)
	}
	p.report(report)
	started := time.Now()
	var server half = s.Conn
	if change != nil && s.trusted {
		// It speaks as this connection does, so later ones have to do so too.
		h.protocols = cfg.NextProtos
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		if server, err = change.serve(cctx, s.Conn, func(ctx context.Context) (*tls.Conn, error) {
			raw, err := dialWay(ctx, to, way)
			if err != nil {
				return nil, err
			}
			s, why := p.connect(ctx, raw, h)
			if why == "" && !s.trusted {
				why = reasonUntrusted
			}
			if why != "" {
				_ = raw.Close()
				return nil, errors.New(why)
			}
			return s.Conn, nil
		}); err != nil {
			slog.Error("cannot change the requests of a connection, so it ends", "error", err)
			return
		}
	}
	sent := p.join(ctx, t, server, from, to, mark, look(!visitor, true))
	switch {
	case visitor:
	case sent > 0:
		p.accepts(report.Source, host)
	case s.trusted && !set.StopOnFailure && time.Since(started) < silentWithin:
		p.refuses(report.Source, host, false)
	}
}

// dialWay connects to a server the way that a policy route chose.
func dialWay(ctx context.Context, to netip.AddrPort, way uint32) (net.Conn, error) {
	d := net.Dialer{Timeout: connectWithin}
	if way != 0 {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			return control(c, func(fd int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(way)) })
		}
	}
	d.SetMultipathTCP(false)
	return d.DialContext(ctx, family(to.Addr()), to.String())
}

// saysNo reports whether a client refused with a message, and not only by
// closing the connection.
func saysNo(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "remote error"
}

func (p *Proxy) refused(source, address, host string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, k := range []refusal{{address: address, host: host}, {source: source, host: host}} {
		if l, ok := p.learned[k]; ok && time.Now().Before(l.until) && (l.silent == 0 || l.silent >= silentRefusal) {
			return l.reason
		}
	}
	return ""
}

func (p *Proxy) learn(address, host, reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keep(refusal{address: address, host: host}, learned{reason: reason})
}

func (p *Proxy) keep(k refusal, l learned) {
	now := time.Now()
	if len(p.learned) >= maxLearned {
		for k, l := range p.learned {
			if now.After(l.until) {
				delete(p.learned, k)
			}
		}
		if len(p.learned) >= maxLearned {
			clear(p.learned)
		}
	}
	l.until = now.Add(learnedFor)
	p.learned[k] = l
}

// refuses notes that a client did not accept our certificate.
func (p *Proxy) refuses(source, host string, certain bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := refusal{source: source, host: host}
	l := learned{reason: reasonRefused}
	if !certain {
		l.silent = p.learned[k].silent + 1
	}
	p.keep(k, l)
}

func (p *Proxy) accepts(source, host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.learned, refusal{source: source, host: host})
}

// Forget makes the proxy try everything again.
func (p *Proxy) Forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.learned)
	clear(p.seen)
}

// Status tells how the proxy is doing.
func (p *Proxy) Status() api.DecryptionStatus {
	out := api.DecryptionStatus{
		Running: true, Connections: int(p.open.Load()), Decrypted: p.decrypted.Load(), Checked: p.checked.Load(), Passed: p.passed.Load(), Stopped: p.stopped.Load(),
		Learned: []api.DecryptionRefusal{},
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, l := range p.learned {
		if time.Now().After(l.until) || l.silent > 0 && l.silent < silentRefusal {
			continue
		}
		r := api.DecryptionRefusal{Host: k.host, Reason: l.reason, Until: l.until}
		if k.source != "" {
			r.Source = &k.source
		}
		if k.address != "" {
			r.Address = &k.address
		}
		out.Learned = append(out.Learned, r)
	}
	slices.SortFunc(out.Learned, func(a, b api.DecryptionRefusal) int { return b.Until.Compare(a.Until) })
	return out
}

func (p *Proxy) report(r Report) {
	r.Time = time.Now()
	switch r.Result {
	case api.DecryptionResultDecrypted:
		p.decrypted.Add(1)
	case api.DecryptionResultChecked:
		p.checked.Add(1)
	case api.DecryptionResultPassed:
		p.passed.Add(1)
	case api.DecryptionResultStopped:
		p.stopped.Add(1)
	}
	for {
		select {
		case p.reports <- r:
			return
		default:
		}
		select {
		case <-p.reports: // nobody listens, so the oldest makes room
		default:
		}
	}
}

// half is one side of a connection that can stop sending and still receive.
type half interface {
	net.Conn
	CloseWrite() error
}

// join sends everything between client and server through the firewall rules,
// until both are done. With look, files are scanned on their way to the client.
// It returns how much the client sent.
func (p *Proxy) join(ctx context.Context, client, server half, from, to netip.AddrPort, mark uint32, look *malware.Session) int64 {
	type way struct {
		to, from half
		n        *int64
		scans    bool // files come this way
	}
	var sent int64
	var between []*net.TCPConn
	ways := []way{{server, client, &sent, false}, {client, server, nil, true}}
	if mark != 0 { // otherwise nothing looks at it
		a, b, err := p.through(ctx, from, to, mark)
		if err != nil {
			slog.Error("cannot pass on a connection", "error", err)
			return 1 // not the fault of the client
		}
		between = []*net.TCPConn{a, b}
		ways = []way{{a, client, &sent, false}, {server, b, nil, false}, {b, server, nil, false}, {client, a, nil, true}}
	}
	// When one side breaks, all of it ends. Without the reset, the port could
	// not be used again for a while.
	end := func() {
		for _, c := range between {
			_ = c.SetLinger(0)
			_ = c.Close()
		}
		_ = client.Close()
		_ = server.Close()
	}
	defer end()
	var wg sync.WaitGroup
	var once sync.Once
	late := (*time.Timer)(nil)
	defer func() {
		if late != nil {
			late.Stop()
		}
	}()
	for _, x := range ways {
		wg.Go(func() {
			var n int64
			var err error
			switch {
			case look != nil && x.n != nil:
				n, err = look.Requests(x.to, x.from, client)
			case look != nil && x.scans:
				err = look.Answers(client, x.from)
			default:
				n, err = p.copy(x.to, x.from)
			}
			if x.n != nil {
				*x.n = n
			}
			if errors.Is(err, malware.ErrStopped) {
				breakOff(client)
			}
			if err != nil {
				end()
				return
			}
			_ = x.to.CloseWrite()
			once.Do(func() { late = time.AfterFunc(halfOpenFor, end) })
		})
	}
	wg.Wait()
	return sent
}

// breakOff ends a connection without the message that says that all was sent.
func breakOff(c half) {
	switch c := c.(type) {
	case *tls.Conn:
		if r, ok := c.NetConn().(*replayed); ok {
			_ = r.SetLinger(0)
			_ = r.Close()
		}
	case interface{ SetLinger(int) error }:
		_ = c.SetLinger(0)
	}
}

func (p *Proxy) copy(to io.Writer, from io.Reader) (int64, error) {
	var n int64
	if r, ok := from.(*replayed); ok {
		var err error
		if n, err = r.first.WriteTo(to); err != nil {
			return n, err
		}
		from = r.TCPConn
	}
	if _, ok := from.(*net.TCPConn); ok {
		if t, ok := to.(*net.TCPConn); ok {
			m, err := t.ReadFrom(from) // the kernel moves the data
			return n + m, err
		}
	}
	b := p.buffers.Get().(*[]byte)
	defer p.buffers.Put(b)
	m, err := io.CopyBuffer(struct{ io.Writer }{to}, struct{ io.Reader }{from}, *b)
	return n + m, err
}
