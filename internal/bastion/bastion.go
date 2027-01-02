package bastion

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	signInTime = 2 * time.Minute
	// browserTime is for those who sign in somewhere else.
	browserTime = 5 * time.Minute
	// Limits on connections that have not signed in yet.
	maxStrangers     = 200
	maxStrangersEach = 10
	maxChannels      = 50 // of one connection

	reportEvery = 5 * time.Second
	aliveEvery  = 30 * time.Second
)

// Service is the SSH server that users connect to.
type Service struct {
	control    *Client
	recordings string
	config     *ssh.ServerConfig
	idle       atomic.Int64 // minutes
	kick       chan struct{}
	// portal says for a service in browsers where it never goes: to the firewall.
	portal func(netip.Addr) bool

	mu        sync.Mutex
	strangers map[string]int
	arriving  map[string]net.Conn // who signs in, by address and port
	visits    map[*visit]bool
	sessions  map[string]*session
}

// NewPortal returns a service for terminals in browsers. It accepts no
// connections, so it needs no key of its own. It refuses servers whose address is
// own, which are those of the firewall.
func NewPortal(socket, recordings string, own func(netip.Addr) bool) *Service {
	s := blank(socket, recordings)
	s.portal = own
	return s
}

func blank(socket, recordings string) *Service {
	return &Service{
		control: NewClient(socket), recordings: recordings, kick: make(chan struct{}, 1),
		strangers: map[string]int{}, arriving: map[string]net.Conn{}, visits: map[*visit]bool{}, sessions: map[string]*session{},
	}
}

// New asks the control service at socket for the key of the bastion.
func New(socket, recordings string) (*Service, error) {
	s := blank(socket, recordings)
	var set Settings
	if err := s.control.Ask("/settings", struct{}{}, &set); err != nil {
		return nil, err
	}
	key, err := ssh.ParsePrivateKey(set.HostKey)
	if err != nil {
		return nil, err
	}
	s.config = &ssh.ServerConfig{
		ServerVersion:               "SSH-2.0-KVGUARD",
		KeyboardInteractiveCallback: s.password,
		PublicKeyCallback:           s.offered,
		VerifiedPublicKeyCallback:   s.proven,
	}
	s.config.AddHostKey(key)
	return s, nil
}

// source groups addresses that one attacker can easily have.
func source(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return a.String()
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	p, _ := ip.Prefix(64)
	return p.String()
}

// Serve accepts connections until ctx ends.
func (s *Service) Serve(ctx context.Context, l net.Listener) error {
	context.AfterFunc(ctx, func() { _ = l.Close() })
	go s.Report(ctx)
	for {
		conn, err := l.Accept()
		if ctx.Err() != nil {
			return nil
		} else if errors.Is(err, net.ErrClosed) {
			return err
		} else if err != nil {
			slog.Warn("cannot accept a connection", "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		from := source(conn.RemoteAddr())
		s.mu.Lock()
		all := 0
		for _, n := range s.strangers {
			all += n
		}
		full := all >= maxStrangers || s.strangers[from] >= maxStrangersEach
		if !full {
			s.strangers[from]++
		}
		s.mu.Unlock()
		if full {
			_ = conn.Close()
			continue
		}
		go s.welcome(conn, from)
	}
}

// ---- signing in ----

// welcomeKey finds the Welcome in the permissions of a connection.
type welcomeKey struct{}

// who splits "ann+nas" into the user and the server.
func who(c ssh.ConnMetadata) (user, server string) {
	user, server, _ = strings.Cut(c.User(), "+")
	return user, server
}

// exactly is the address of a user for the record.
func exactly(a net.Addr) string {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return ""
	}
	return ap.Addr().Unmap().WithZone("").String()
}

func (s *Service) login(c ssh.ConnMetadata, l Login) (Welcome, error) {
	l.User, _ = who(c)
	l.Address = exactly(c.RemoteAddr())
	var w Welcome
	return w, s.control.Ask("/login", l, &w)
}

var errWrong = errors.New("not signed in")

func allowed(w Welcome) (*ssh.Permissions, error) {
	if w.Ticket == "" {
		return nil, errWrong
	}
	return &ssh.Permissions{ExtraData: map[any]any{welcomeKey{}: w}}, nil
}

func prompt(ask ssh.KeyboardInteractiveChallenge, text string) (string, error) {
	a, err := ask("", "", []string{text}, []bool{false})
	if err != nil || len(a) != 1 {
		return "", errors.Join(errWrong, err)
	}
	return a[0], nil
}

// finish asks for the code if the control service wants one, and tells the
// user why it refuses.
func (s *Service) finish(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge, l Login) (*ssh.Permissions, error) {
	w, err := s.login(c, l)
	if err == nil && w.CodeNeeded && l.Code == "" {
		if l.Code, err = prompt(ask, "Code from your authenticator app: "); err != nil {
			return nil, err
		}
		if l.Code == "" {
			return nil, errWrong
		}
		w, err = s.login(c, l)
	}
	if err != nil {
		slog.Error("cannot sign a user in", "error", err)
		w.Refused = ErrNoAnswer.Error()
	}
	if w.Refused != "" {
		_, _ = ask("", sentence(w.Refused), nil, nil)
	}
	return allowed(w)
}

func (s *Service) password(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	u, _ := who(c)
	q := Browser{User: u, Address: exactly(c.RemoteAddr())}
	var page Page
	if err := s.control.Ask("/browser", q, &page); err != nil {
		slog.Error("cannot offer to sign in with a browser", "error", err)
	}
	text := "Password: "
	if page.Link != "" {
		text = "Password, or only Enter to sign in with your browser: "
	}
	p, err := prompt(ask, text)
	if err != nil {
		return nil, err
	}
	if p == "" && page.Link != "" {
		s.mu.Lock()
		raw := s.arriving[c.RemoteAddr().String()]
		s.mu.Unlock()
		if raw != nil {
			_ = raw.SetDeadline(time.Now().Add(browserTime))
		}
		return s.browser(ask, q)
	}
	return s.finish(c, ask, Login{Password: p})
}

// browser waits until the user signed in on the SSL VPN portal and entered the code.
func (s *Service) browser(ask ssh.KeyboardInteractiveChallenge, q Browser) (*ssh.Permissions, error) {
	var page Page
	q.Start = true
	if err := s.control.Ask("/browser", q, &page); err != nil || page.Code == "" {
		_, _ = ask("", sentence(ErrNoAnswer.Error()), nil, nil)
		return nil, errors.Join(errWrong, err)
	}
	q.Start, q.ID = false, page.ID
	text := "Open " + page.Link + " in your browser, sign in, and enter this code: " + page.Code
	for range 10 {
		if _, err := ask("", text, []string{"Press Enter when that is done: "}, []bool{true}); err != nil {
			return nil, errors.Join(errWrong, err)
		}
		var now Page
		if err := s.control.Ask("/browser", q, &now); err != nil {
			return nil, err
		}
		if now.Refused != "" {
			_, _ = ask("", sentence(now.Refused), nil, nil)
			return nil, errWrong
		}
		if now.Ticket != "" {
			return allowed(now.Welcome)
		}
		text = "The code " + page.Code + " was not entered at " + page.Link + " yet."
	}
	return nil, errWrong
}

func (s *Service) offered(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	w, err := s.login(c, Login{Key: key.Marshal()})
	if err != nil || w.Refused != "" {
		return nil, errWrong
	}
	return &ssh.Permissions{}, nil
}

func (s *Service) proven(c ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
	l := Login{Key: key.Marshal(), Proven: true}
	w, err := s.login(c, l)
	if err != nil {
		return nil, err
	}
	if w.CodeNeeded {
		return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
			KeyboardInteractiveCallback: func(c ssh.ConnMetadata, ask ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
				code, err := prompt(ask, "Code from your authenticator app: ")
				if err != nil || code == "" {
					return nil, errWrong
				}
				l := l
				l.Code = code
				return s.finish(c, ask, l)
			},
		}}
	}
	return allowed(w)
}

// ---- connections ----

// visit is a connection of a signed-in user.
type visit struct {
	s    *Service
	conn *ssh.ServerConn
	Welcome
	server  string // chosen with the user name
	address string

	mu    sync.Mutex
	links map[string]*ssh.Client // open connections by server
}

func (s *Service) welcome(raw net.Conn, from string) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(signInTime))
	s.mu.Lock()
	s.arriving[raw.RemoteAddr().String()] = raw
	s.mu.Unlock()
	conn, channels, requests, err := ssh.NewServerConn(raw, s.config)
	s.mu.Lock()
	delete(s.arriving, raw.RemoteAddr().String())
	if s.strangers[from]--; s.strangers[from] == 0 {
		delete(s.strangers, from)
	}
	s.mu.Unlock()
	if err != nil {
		return
	}
	_ = raw.SetDeadline(time.Time{})
	w, ok := conn.Permissions.ExtraData[welcomeKey{}].(Welcome)
	if !ok {
		return
	}
	v := &visit{s: s, conn: conn, Welcome: w, links: map[string]*ssh.Client{}}
	_, v.server = who(conn)
	v.address = exactly(raw.RemoteAddr())
	s.mu.Lock()
	s.visits[v] = true
	s.mu.Unlock()
	s.changed()
	done := make(chan struct{})
	defer s.leave(v)
	defer close(done)
	go alive(conn, done)
	go ssh.DiscardRequests(requests)
	slots := make(chan struct{}, maxChannels)
	for ch := range channels {
		run := v.shell
		switch ch.ChannelType() {
		case "session":
		case "direct-tcpip":
			run = v.tunnel
		default:
			_ = ch.Reject(ssh.UnknownChannelType, "The bastion does not offer this")
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				run(ch)
			}()
		default:
			_ = ch.Reject(ssh.ResourceShortage, "Too many sessions at once")
		}
	}
}

// leave forgets a visit and closes what it opened.
func (s *Service) leave(v *visit) {
	s.mu.Lock()
	delete(s.visits, v)
	s.mu.Unlock()
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, l := range v.links {
		_ = l.Close()
	}
}

// alive closes a connection whose other side is gone.
func alive(c ssh.Conn, done <-chan struct{}) {
	t := time.NewTicker(aliveEvery)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		late := time.AfterFunc(aliveEvery, func() { _ = c.Close() })
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		late.Stop()
		if err != nil {
			return
		}
	}
}

// ---- reports ----

func (s *Service) changed() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Report tells the control service who is there, and does what it orders. While
// the control service restarts, sessions go on. It runs until ctx ends.
func (s *Service) Report(ctx context.Context) {
	go s.typing(ctx)
	t := time.NewTicker(reportEvery)
	defer t.Stop()
	for {
		r := Report{Portal: s.portal != nil, Tickets: []string{}, Sessions: []Session{}}
		s.mu.Lock()
		for v := range s.visits {
			r.Tickets = append(r.Tickets, v.Ticket)
		}
		for _, x := range s.sessions {
			r.Sessions = append(r.Sessions, x.Session)
		}
		s.mu.Unlock()
		var o Orders
		if err := s.control.Ask("/report", r, &o); err != nil {
			slog.Warn("the control service does not answer", "error", err)
		} else {
			s.idle.Store(int64(o.IdleMinutes))
		}
		s.mu.Lock()
		limit := time.Duration(s.idle.Load()) * time.Minute
		for id, x := range s.sessions {
			if why, ok := o.End[id]; ok {
				go x.end(why)
			} else if x.Until != nil && time.Now().After(*x.Until) {
				go x.end("The time that was approved is over")
			} else if limit > 0 && time.Since(time.Unix(0, x.used.Load())) > limit {
				go x.end("Nothing happened for a while, so the session was ended")
			}
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-s.kick:
		case <-t.C:
		}
	}
}

// typing passes on what administrators type in sessions that they joined.
func (s *Service) typing(ctx context.Context) {
	for ctx.Err() == nil {
		var all []Typed
		if err := s.control.ask(ctx, "/typed", Typing{s.portal != nil}, &all); err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for _, t := range all {
			s.mu.Lock()
			x := s.sessions[t.Session]
			s.mu.Unlock()
			if x != nil {
				x.join(t.By, t.Text)
			}
		}
	}
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ---- servers ----

// Dial connects to a server, but never to an address that is own. That is looked at
// after a name became an address.
func Dial(ctx context.Context, address string, own func(netip.Addr) bool) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	if own != nil {
		d.Control = func(_, to string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(to)
			if err == nil && own(ap.Addr().Unmap().WithZone("")) {
				err = errors.New("it is the firewall itself")
				slog.Warn("the SSL VPN portal does not open the firewall itself", "address", to)
			}
			return err
		}
	}
	return d.DialContext(ctx, "tcp", address)
}

func certified(key ssh.Signer, certificate []byte) (ssh.Signer, error) {
	k, err := ssh.ParsePublicKey(certificate)
	if err != nil {
		return nil, err
	}
	c, ok := k.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("this is not a certificate")
	}
	return ssh.NewCertSigner(c, key)
}

// link connects to a server, or gives the connection that the visit has.
func (v *visit) link(t Target) (*ssh.Client, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if l := v.links[t.Server]; l != nil {
		return l, nil
	}
	var auth []ssh.AuthMethod
	if t.Password != "" {
		auth = []ssh.AuthMethod{ssh.Password(t.Password), ssh.KeyboardInteractive(func(_, _ string, questions []string, shown []bool) ([]string, error) {
			out := make([]string, len(questions))
			for i := range questions {
				if !shown[i] {
					out[i] = t.Password
				}
			}
			return out, nil
		})}
	} else {
		key, err := ssh.ParsePrivateKey(t.Key)
		if err != nil {
			return nil, err
		}
		if t.Certificate != nil {
			if key, err = certified(key, t.Certificate); err != nil {
				return nil, err
			}
		}
		auth = []ssh.AuthMethod{ssh.PublicKeys(key)}
	}
	var wrong error
	config := &ssh.ClientConfig{
		User: t.Login, Auth: auth, ClientVersion: "SSH-2.0-KVGUARD",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			var ok struct{}
			wrong = v.s.control.Ask("/host-key", HostKey{v.Ticket, t.Server, key.Marshal()}, &ok)
			return wrong
		},
	}
	// Ask for the kind of key that is known, because a server can have more.
	switch t.KeyType {
	case "":
	case ssh.KeyAlgoRSA:
		config.HostKeyAlgorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	default:
		config.HostKeyAlgorithms = []string{t.KeyType}
	}
	raw, err := Dial(context.Background(), t.Address, v.s.portal)
	if err != nil {
		return nil, fmt.Errorf("the server %s does not answer", t.Server)
	}
	_ = raw.SetDeadline(time.Now().Add(45 * time.Second))
	conn, channels, requests, err := ssh.NewClientConn(raw, t.Address, config)
	if err != nil {
		_ = raw.Close()
		slog.Warn("cannot sign in to a server", "server", t.Server, "error", err)
		if wrong != nil {
			return nil, wrong
		} else if strings.Contains(err.Error(), "unable to authenticate") {
			what := "account"
			if t.Certificate != nil {
				what = "certificate"
			}
			return nil, fmt.Errorf("the server %s does not accept the %s of the bastion. Ask an administrator of the firewall", t.Server, what)
		}
		return nil, fmt.Errorf("cannot connect to %s: %w", t.Server, err)
	}
	_ = raw.SetDeadline(time.Time{})
	l := ssh.NewClient(conn, channels, requests)
	v.links[t.Server] = l
	done := make(chan struct{})
	go alive(l, done)
	go func() {
		_ = l.Wait()
		close(done)
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.links[t.Server] == l {
			delete(v.links, t.Server)
		}
	}()
	return l, nil
}
