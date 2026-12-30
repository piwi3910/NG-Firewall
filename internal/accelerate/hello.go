package accelerate

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	helloEvery = time.Second
	// silentFor is how long a proxy may be silent before connections pass
	// without it.
	silentFor = 3500 * time.Millisecond
	question  = greeting + "?"
	answer    = greeting + "!"
)

// hello asks the proxies at the other ends of the tunnels whether they are
// there, and answers them. Nothing is sent to a proxy that does not answer.
type hello struct {
	busy func() bool
	wake chan struct{}

	mu      sync.Mutex
	peers   []Peer
	sockets map[string]*net.UDPConn // by tunnel
	heard   map[string]time.Time    // by site
}

func newHello(busy func() bool) *hello {
	return &hello{busy: busy, wake: make(chan struct{}, 1), sockets: map[string]*net.UDPConn{}, heard: map[string]time.Time{}}
}

func (h *hello) configure(peers []Peer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// A tunnel can have a new address, so all sockets are made again.
	for t, c := range h.sockets {
		_ = c.Close()
		delete(h.sockets, t)
	}
	h.peers = peers
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *hello) ready() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []string{}
	for _, p := range h.peers {
		if time.Since(h.heard[p.Site]) < silentFor && !slices.Contains(out, p.Site) {
			out = append(out, p.Site)
		}
	}
	slices.Sort(out)
	return out
}

func (h *hello) run(ctx context.Context) {
	for {
		h.ask(ctx)
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
		case <-time.After(helloEvery):
		}
	}
}

func (h *hello) ask(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.peers {
		c := h.sockets[p.Tunnel]
		if c == nil {
			var err error
			if c, err = openHello(ctx, p); err != nil {
				slog.Debug("cannot use a tunnel yet", "tunnel", p.Tunnel, "error", err)
				continue
			}
			h.sockets[p.Tunnel] = c
			go h.listen(c)
		}
		to, err := netip.ParseAddr(p.Address)
		if err != nil {
			continue
		}
		if _, err := c.WriteToUDPAddrPort([]byte(question), netip.AddrPortFrom(to, HelloPort)); err != nil {
			// The tunnel may have been made again.
			_ = c.Close()
			delete(h.sockets, p.Tunnel)
		}
	}
}

func openHello(ctx context.Context, p Peer) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return control(c, func(fd int) error {
			if err := unix.BindToDevice(fd, p.Tunnel); err != nil {
				return err
			}
			return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(p.Mark))
		})
	}}
	c, err := lc.ListenPacket(ctx, "udp6", net.JoinHostPort(p.Own, strconv.Itoa(HelloPort)))
	if err != nil {
		return nil, err
	}
	return c.(*net.UDPConn), nil
}

func (h *hello) listen(c *net.UDPConn) {
	b := make([]byte, 64)
	for {
		n, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			return
		}
		switch string(b[:n]) {
		case question:
			if !h.busy() {
				_, _ = c.WriteToUDPAddrPort([]byte(answer), from)
			}
		case answer:
			h.mu.Lock()
			for _, p := range h.peers {
				if p.Address == from.Addr().String() {
					h.heard[p.Site] = time.Now()
				}
			}
			h.mu.Unlock()
		}
	}
}
