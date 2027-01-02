package accelerate

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"
)

const (
	connectWithin = 10 * time.Second
	maxOpen       = 16_384
	busyAt        = maxOpen * 3 / 4
	// When the choice of lines changes, connections follow for this long.
	followFor   = 5 * time.Second
	followEvery = 250 * time.Millisecond
)

// leg is a connection that a policy route sent over a line. The rules may choose
// another one while it lasts.
type leg struct {
	client, server netip.AddrPort
	plain, line    *net.TCPConn
	way            uint32
}

// Proxy accelerates the connections that the firewall rules send to it.
type Proxy struct {
	settings       atomic.Pointer[Settings]
	slots          chan struct{}
	open, total    atomic.Int64
	sent, received counter
	hello          *hello

	mu    sync.Mutex
	legs  map[*leg]bool
	moved chan struct{}

	// These differ in tests, which have no firewall rules.
	dialLine  func(ctx context.Context, from, to netip.AddrPort, way uint32) (*net.TCPConn, error)
	dialPlain func(ctx context.Context, from, to netip.AddrPort) (*net.TCPConn, error)
	marks     func(from, to netip.AddrPort) (ctmark.Marks, error)
}

// New creates a proxy.
func New(s Settings) *Proxy {
	p := &Proxy{slots: make(chan struct{}, maxOpen), legs: map[*leg]bool{}, moved: make(chan struct{}, 1), dialLine: dialLine, marks: ctmark.OfAnswers}
	p.hello = newHello(p.busy)
	p.Configure(s)
	return p
}

// Configure changes the settings for new connections.
func (p *Proxy) Configure(s Settings) {
	p.settings.Store(&s)
	p.hello.configure(s.Peers)
}

func (p *Proxy) busy() bool { return p.open.Load() >= busyAt }

// Status tells how the proxy is doing.
func (p *Proxy) Status() Status {
	return Status{Open: int(p.open.Load()), Total: p.total.Load(), Busy: p.busy(), Ready: p.hello.ready(),
		Sent: p.sent.plain.Load(), SentLine: p.sent.line.Load(), Received: p.received.plain.Load(), ReceivedLine: p.received.line.Load()}
}

func (p *Proxy) accept(l net.Listener, serve func(*net.TCPConn)) error {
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
		p.open.Add(1)
		p.total.Add(1)
		go func() {
			defer func() { p.open.Add(-1); <-p.slots }()
			serve(c.(*net.TCPConn))
		}()
	}
}

// fromPlain takes a connection of a client here to another site.
func (p *Proxy) fromPlain(c *net.TCPConn) {
	_ = c.SetLinger(0) // ends with an error, unless all went well
	defer c.Close()
	s := p.settings.Load()
	client, server := unmap(c.RemoteAddr()), unmap(c.LocalAddr())
	// The answers are asked for, because their addresses are the ones used here.
	m, err := p.marks(server, client)
	if err != nil {
		// Without it the connection could leave over a line that it must not.
		slog.Error("the line of a connection is unknown, so it is refused", "error", err)
		return
	}
	way := s.way(m.Mark)
	line, err := p.dialLine(context.Background(), client, server, way)
	if err != nil {
		slog.Debug("cannot connect to the other site", "error", err)
		return
	}
	_ = line.SetLinger(0)
	defer line.Close()
	if way != 0 {
		l := &leg{client: client, server: server, plain: c, line: line, way: way}
		p.mu.Lock()
		p.legs[l] = true
		p.mu.Unlock()
		defer func() {
			p.mu.Lock()
			delete(p.legs, l)
			p.mu.Unlock()
		}()
	}
	p.join(line, c, greeting, s.Compress)
}

func (s *Settings) way(mark uint32) uint32 {
	if mark&s.WayBack != 0 {
		return 0
	}
	return mark & s.WayMask
}

// fromLine takes a connection from the proxy of another site.
func (p *Proxy) fromLine(c *net.TCPConn) {
	_ = c.SetLinger(0)
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(connectWithin))
	b := make([]byte, len(greeting))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != greeting {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	p.received.line.Add(int64(len(b)))
	plain, err := p.dialPlain(context.Background(), unmap(c.RemoteAddr()), unmap(c.LocalAddr()))
	if err != nil {
		slog.Debug("cannot connect to the server", "error", err)
		return
	}
	_ = plain.SetLinger(0)
	defer plain.Close()
	p.join(c, plain, "", p.settings.Load().Compress)
}

// join sends data both ways until both sides are done.
func (p *Proxy) join(line, plain *net.TCPConn, greet string, compress bool) {
	end := func() { _ = line.Close(); _ = plain.Close() }
	opened, wg, ok := make(chan struct{}), sync.WaitGroup{}, atomic.Int32{}
	var once sync.Once
	open := func() { once.Do(func() { close(opened) }) }
	if greet == "" {
		open()
	}
	wg.Go(func() {
		defer open()
		if encode(line, plain, greet, compress, &p.sent, open) != nil {
			end()
			return
		}
		ok.Add(1)
	})
	wg.Go(func() {
		<-opened // a connection that did not begin cannot be read
		if decode(plain, line, &p.received) != nil {
			end()
			return
		}
		ok.Add(1)
	})
	wg.Wait()
	if ok.Load() == 2 {
		_ = line.SetLinger(-1)
		_ = plain.SetLinger(-1)
	}
}

// Moved says that the rules chose other lines.
func (p *Proxy) Moved() {
	select {
	case p.moved <- struct{}{}:
	default:
	}
}

// follow moves connections to the lines that the rules choose for them. The
// rules do that when the next packet of the client comes, so a client that is
// silent gets a question whether it is still there.
func (p *Proxy) follow(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.moved:
		}
		s := p.settings.Load()
		p.mu.Lock()
		legs := make([]*leg, 0, len(p.legs))
		for l := range p.legs {
			legs = append(legs, l)
		}
		p.mu.Unlock()
		for _, l := range legs {
			_ = l.plain.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: time.Second, Interval: time.Second, Count: 10})
		}
		for end := time.Now().Add(followFor); len(legs) > 0 && time.Now().Before(end); {
			for _, l := range legs {
				m, err := p.marks(l.server, l.client)
				if way := s.way(m.Mark); err == nil && way != l.way && setMark(l.line, MarkLine|way) == nil {
					l.way = way
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(followEvery):
			}
		}
		for _, l := range legs {
			_ = l.plain.SetKeepAliveConfig(keepAlive)
		}
	}
}
