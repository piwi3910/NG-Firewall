package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

const (
	// maxOpen limits the clients, and maxEach those with one address, so that
	// one device cannot take the proxy from the others.
	maxOpen, maxEach = 16384, 1024
	// greetWithin is how long a client may take to say what it wants.
	greetWithin = 30 * time.Second
	// repeatAfter is when the same refusal is written to the log again.
	repeatAfter = 10 * time.Minute
)

// Protocol is how a client speaks to the proxy.
type Protocol string

// The protocols of the proxy.
const (
	Web   Protocol = "http"
	Socks Protocol = "socks"
	FTP   Protocol = "ftp"
)

// Protocols lists all of them.
var Protocols = []Protocol{Web, Socks, FTP}

// client is a device that uses the proxy.
type client struct {
	addr netip.Addr
	here netip.Addr // address of the firewall that it knows
	zone int
	ZoneSettings
}

// Status is what kvguardd asks for.
type Status struct {
	Open    map[Protocol]int   `json:"open"`
	Total   map[Protocol]int64 `json:"total"`
	Refused int64              `json:"refused"` // by the settings of the proxy
	Failed  int64              `json:"failed"`  // servers that a policy refused, or that did not answer
	Clients []ClientStatus     `json:"clients"`
}

// ClientStatus is about one address.
type ClientStatus struct {
	Address string    `json:"address"`
	User    string    `json:"user,omitempty"`
	Open    int       `json:"open"`
	Total   int64     `json:"total"`
	Seen    time.Time `json:"seen"`
}

// Refusal is something the proxy itself did not do for a device.
type Refusal struct {
	Time   time.Time `json:"time"`
	Source string    `json:"source"`
	User   string    `json:"user,omitempty"`
	What   string    `json:"what"`
	Why    string    `json:"why"`
}

// Proxy serves all zones.
type Proxy struct {
	settings atomic.Pointer[Settings]
	apps     atomic.Pointer[refusedApps]
	judges   *websites.Judges
	net      *network
	// connect opens a connection for a client. Tests replace it.
	connect func(ctx context.Context, c client, host, port string) (net.Conn, error)

	people   *people
	refusals chan Refusal
	ways     ways
	slots    chan struct{}

	mu      sync.Mutex
	open    map[Protocol]int
	total   map[Protocol]int64
	clients map[netip.Addr]*ClientStatus
	conns   map[netip.Addr]map[net.Conn]bool
	said    map[string]time.Time
	refused int64
	failed  int64
}

// New makes a proxy with these settings.
func New(s Settings) *Proxy {
	p := &Proxy{refusals: make(chan Refusal, 256), slots: make(chan struct{}, maxOpen), open: map[Protocol]int{}, total: map[Protocol]int64{},
		clients: map[netip.Addr]*ClientStatus{}, conns: map[netip.Addr]map[net.Conn]bool{}, said: map[string]time.Time{}}
	p.judges = websites.NewJudges(websites.Dir)
	p.use(s)
	p.people = newPeople()
	p.connect = p.dial
	p.ways.proxy = p
	return p
}

// accept serves the clients that come to l.
func (p *Proxy) accept(l net.Listener, zone int, kind Protocol, serve func(net.Conn, client)) error {
	z := p.settings.Load().Zones[zone]
	for {
		x, err := l.Accept()
		if err != nil {
			if errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE) || errors.Is(err, unix.ECONNABORTED) {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		c := client{zone: zone, ZoneSettings: z}
		if a, ok := x.RemoteAddr().(*net.TCPAddr); ok {
			c.addr = a.AddrPort().Addr().Unmap().WithZone("")
		}
		if t, ok := x.(*net.TCPConn); ok {
			if to, err := decrypt.OriginalDest(t); err == nil {
				c.here = to.Addr()
			}
		}
		if !p.enter(kind, c, x) {
			_ = x.Close()
			continue
		}
		go func() {
			t := &tracked{Conn: x, from: c}
			t.leave = func() { p.leave(kind, c, x) }
			serve(t, c)
		}()
	}
}

// tracked is a connection that counts until it is closed.
type tracked struct {
	net.Conn
	once  sync.Once
	leave func()
	from  client
}

func (t *tracked) Close() error {
	t.once.Do(t.leave)
	return t.Conn.Close()
}

func (p *Proxy) enter(kind Protocol, c client, x net.Conn) bool {
	select {
	case p.slots <- struct{}{}:
	default:
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.conns[c.addr]) >= maxEach {
		<-p.slots
		return false
	}
	s := p.clients[c.addr]
	if s == nil {
		s = &ClientStatus{Address: c.addr.String()}
		p.clients[c.addr] = s
		p.conns[c.addr] = map[net.Conn]bool{}
	}
	s.Open++
	s.Total++
	s.Seen = time.Now()
	p.conns[c.addr][x] = true
	p.open[kind]++
	p.total[kind]++
	return true
}

func (p *Proxy) leave(kind Protocol, c client, x net.Conn) {
	<-p.slots
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.clients[c.addr]
	s.Open--
	s.Seen = time.Now()
	delete(p.conns[c.addr], x)
	p.open[kind]--
}

// tidy forgets clients that are gone. Call it now and then.
func (p *Proxy) tidy() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for a, s := range p.clients {
		if s.Open == 0 && time.Since(s.Seen) > time.Hour {
			delete(p.clients, a)
			delete(p.conns, a)
		}
	}
	for k, t := range p.said {
		if time.Since(t) > repeatAfter {
			delete(p.said, k)
		}
	}
}

// drop ends all connections of an address.
func (p *Proxy) drop(a netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for x := range p.conns[a] {
		_ = x.Close()
	}
}

// Status says what the proxy does now.
func (p *Proxy) Status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := Status{Open: map[Protocol]int{}, Total: map[Protocol]int64{}, Refused: p.refused, Failed: p.failed, Clients: []ClientStatus{}}
	for _, k := range Protocols {
		out.Open[k], out.Total[k] = p.open[k], p.total[k]
	}
	for a, s := range p.clients {
		x := *s
		x.User = p.people.name(a)
		out.Clients = append(out.Clients, x)
	}
	slices.SortFunc(out.Clients, func(a, b ClientStatus) int { return b.Seen.Compare(a.Seen) })
	return out
}

// refuse counts and reports what the settings do not allow. It returns why.
func (p *Proxy) refuse(c client, what, why string) error {
	r := Refusal{Time: time.Now(), Source: c.addr.String(), User: p.people.name(c.addr), What: clean(what), Why: why}
	p.mu.Lock()
	p.refused++
	key := r.Source + " " + r.What
	_, again := p.said[key]
	if !again && len(p.said) < 4096 {
		p.said[key] = r.Time
	}
	p.mu.Unlock()
	if !again {
		select {
		case p.refusals <- r:
		default: // nobody reads them, or there are too many
		}
	}
	return refusedError(why)
}

// clean makes text of a client fit for a log entry.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}

type refusedError string

func (e refusedError) Error() string { return string(e) }

// errStopped stands for a connection that did not come about.
var (
	errStopped  = errors.New("the policies of the firewall do not allow this connection, or the server does not answer")
	errNoServer = errors.New("there is no server with this name")
	errHere     = errors.New("this address does not lead to a server")
	errFamily   = errors.New("this server only has an address of the other IP version, which this device does not have")
)

// resolver asks for names as the client would.
func (p *Proxy) resolver(c client) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, kind, _ string) (net.Conn, error) {
		if !c.DNS || !c.here.IsValid() {
			return new(net.Dialer).DialContext(ctx, kind[:3], "127.0.0.1:53")
		}
		to := netip.AddrPortFrom(c.here, 53)
		if strings.HasPrefix(kind, "tcp") {
			return p.net.dial(ctx, c.zone, c.addr, to)
		}
		return p.net.open(unix.SOCK_DGRAM, c.zone, c.addr, to)
	}}
}

// dial opens a connection in the name of c. host is a name or an address.
func (p *Proxy) dial(ctx context.Context, c client, host, port string) (net.Conn, error) {
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return nil, errHere
	}
	p.net.announce(ctx, c.addr)
	var to []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		to = []netip.Addr{a.Unmap()}
	} else {
		ctx, cancel := context.WithTimeout(ctx, connectWithin)
		to, err = p.resolver(c).LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
		cancel()
		if err != nil || len(to) == 0 {
			p.count(&p.failed)
			return nil, errNoServer
		}
	}
	// Addresses that the device can reach as it is come first.
	var same, rest []netip.Addr
	for _, a := range to {
		if a = a.Unmap(); !usable(a) {
			continue
		}
		if a.Is4() == c.addr.Is4() {
			same = append(same, a)
		} else {
			rest = append(rest, a)
		}
	}
	if len(same)+len(rest) == 0 {
		return nil, errHere
	}
	from := c.addr
	if len(same) == 0 {
		o, ok := p.net.other(c.addr)
		if !ok {
			return nil, errFamily
		}
		p.net.announce(ctx, o)
		if err := p.people.also(ctx, c.addr, o); err != nil {
			return nil, err
		}
		from, same = o, rest
	}
	err = errStopped
	for _, a := range same[:min(len(same), 3)] {
		var x *net.TCPConn
		if x, err = p.net.dial(ctx, c.zone, from, netip.AddrPortFrom(a, uint16(n))); err == nil {
			return x, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	p.count(&p.failed)
	if errors.Is(err, syscall.ECONNREFUSED) {
		return nil, fmt.Errorf("the server at %s has nothing on port %d, or a policy of the firewall refuses it", host, n)
	}
	return nil, errStopped
}

func (p *Proxy) count(n *int64) {
	p.mu.Lock()
	*n++
	p.mu.Unlock()
}

// usable leaves out what never leads to a server elsewhere, and this machine
// above all.
func usable(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// leftTime and leftBytes limit what happens after one direction of a connection broke.
const (
	leftTime  = 10 * time.Second
	leftBytes = 1 << 20
)

// join passes everything on between two connections until both are done.
func join(a, b net.Conn) {
	pass := func(to, from net.Conn) {
		to, from = plain(to), source(from)
		_, err := io.Copy(to, from)
		if no := refusedError(""); errors.As(err, &no) {
			_, _ = a.Close(), b.Close()
			return
		}
		if w, ok := to.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		} else {
			_, _ = a.Close(), b.Close()
		}
		if err != nil {
			// A server can answer and close before it has read everything, and then
			// nothing more can be sent to it. Its answer still has to arrive.
			// Closing with something unread would make Linux throw that away.
			end := time.Now().Add(leftTime)
			_, _ = a.SetDeadline(end), b.SetDeadline(end)
			_, _ = io.CopyN(io.Discard, from, leftBytes)
		}
	}
	var other sync.WaitGroup
	other.Go(func() { pass(a, b) })
	pass(b, a)
	other.Wait()
	_, _ = a.Close(), b.Close()
}

// plain gives the connection itself, so that the kernel can pass data on
// without showing it to us.
func plain(c net.Conn) net.Conn {
	if w, ok := c.(*watched); ok {
		c = w.Conn
	}
	if t, ok := c.(*tracked); ok {
		return t.Conn
	}
	return c
}

// source is plain for the side that is read, where something may have to look.
func source(c net.Conn) net.Conn {
	if w, ok := c.(*watched); ok && !w.w.over() {
		return &watched{plain(w), w.w, w.client}
	}
	return plain(c)
}

// Run serves until ctx ends. ready is called once clients can connect.
func (p *Proxy) Run(ctx context.Context, socket string, ready func()) error {
	s := p.settings.Load()
	n, path, err := newNetwork()
	if err != nil {
		return err
	}
	p.net = n
	defer disconnect()
	if err := n.connect(ctx, s.Zones, path); err != nil {
		return err
	}
	if err := giveUp(); err != nil {
		slog.Warn("cannot give up rights that are not needed any more", "error", err)
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	failed := make(chan error, 3*len(s.Zones)+1)
	serve := func(l net.Listener, f func() error) {
		context.AfterFunc(ctx, func() { _ = l.Close() })
		go func() { failed <- f() }()
	}
	lc := net.ListenConfig{KeepAliveConfig: keepAlive}
	lc.SetMultipathTCP(false)
	for i, z := range s.Zones {
		for _, x := range []struct {
			port  int
			kind  Protocol
			serve func(net.Conn, client)
		}{{z.Web, Web, p.web(ctx)}, {z.Socks, Socks, p.socks}, {z.FTP, FTP, p.ftp}} {
			if x.port == 0 {
				continue
			}
			l, err := lc.Listen(ctx, "tcp", ":"+strconv.Itoa(x.port))
			if err != nil {
				return err
			}
			serve(l, func() error { return p.accept(l, i, x.kind, x.serve) })
		}
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	h := &http.Server{Handler: p.handler(), ReadHeaderTimeout: 5 * time.Second}
	serve(l, func() error { return h.Serve(l) })
	go p.keep(ctx)
	go p.judges.Follow(ctx)
	ready()
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}

func (p *Proxy) keep(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.tidy()
			p.ways.tidy()
			p.people.again(ctx, p.settings.Load().SignIn, func(a netip.Addr) bool {
				p.mu.Lock()
				defer p.mu.Unlock()
				return len(p.conns[a]) > 0
			}, p.drop)
		}
	}
}
