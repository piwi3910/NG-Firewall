// Package mdns passes device discovery between networks. It repeats every
// multicast DNS packet of one network in the others, unchanged.
package mdns

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const port = 5353

var (
	group4 = net.IPv4(224, 0, 0, 251)
	group6 = net.ParseIP("ff02::fb")
)

// Repeater passes packets while a configuration asks for it.
type Repeater struct {
	key    string
	stop   context.CancelFunc
	failed string
}

// Follow starts, stops or restarts the repeater to match c.
func (r *Repeater) Follow(ctx context.Context, c model.Config) {
	var ports []net.Interface
	for _, n := range render.DiscoveryPorts(c) {
		if i, err := net.InterfaceByName(n); err == nil && i.Flags&net.FlagUp != 0 {
			ports = append(ports, *i)
		}
	}
	key := ""
	if len(ports) > 1 {
		for _, i := range ports {
			// The addresses are part of it, because a group is joined with one.
			as, _ := i.Addrs()
			key += fmt.Sprint(i.Index, i.Name, as, ";")
		}
	}
	if key == r.key {
		return
	}
	if r.stop != nil {
		r.stop()
		r.stop = nil
	}
	r.key = key
	if key == "" {
		return
	}
	sub, stop := context.WithCancel(ctx)
	if err := start(sub, ports); err != nil {
		stop()
		r.key = "" // try again
		if r.failed != err.Error() {
			slog.Error("device discovery between networks failed", "error", err)
			r.failed = err.Error()
		}
		return
	}
	r.failed = ""
	r.stop = stop
}

// guard recognizes packets that came back, such as from a second firewall
// that repeats between the same networks.
type guard struct {
	mu   sync.Mutex
	sent map[[33]byte]time.Time
}

func (g *guard) key(iface int, b []byte) (k [33]byte) {
	h := sha256.Sum256(fmt.Appendf(nil, "%d:%s", iface, b))
	copy(k[:], h[:])
	return k
}

func (g *guard) add(iface int, b []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if len(g.sent) > 1000 {
		for k, t := range g.sent {
			if now.Sub(t) > time.Second {
				delete(g.sent, k)
			}
		}
	}
	g.sent[g.key(iface, b)] = now
}

func (g *guard) returned(iface int, b []byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.sent[g.key(iface, b)]
	return ok && time.Since(t) < time.Second
}

// own reports whether a is an address of this machine.
func own(a net.Addr) bool {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return true
	}
	ip, _ := netip.AddrFromSlice(u.IP)
	as, _ := net.InterfaceAddrs()
	return slices.ContainsFunc(as, func(x net.Addr) bool {
		n, ok := x.(*net.IPNet)
		if !ok {
			return false
		}
		y, _ := netip.AddrFromSlice(n.IP)
		return y.Unmap() == ip.Unmap()
	})
}

func start(ctx context.Context, ports []net.Interface) error {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		cerr := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		})
		if cerr != nil {
			return cerr
		}
		return err
	}}
	g := &guard{sent: map[[33]byte]time.Time{}}
	c4, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return err
	}
	p4 := ipv4.NewPacketConn(c4)
	for _, i := range ports {
		if err := p4.JoinGroup(&i, &net.UDPAddr{IP: group4}); err != nil {
			c4.Close()
			return fmt.Errorf("%s: %w", i.Name, err)
		}
	}
	if err := p4.SetControlMessage(ipv4.FlagInterface, true); err != nil {
		c4.Close()
		return err
	}
	_ = p4.SetMulticastLoopback(false)
	_ = p4.SetMulticastTTL(255)
	go func() { <-ctx.Done(); c4.Close() }()
	go func() {
		b := make([]byte, 9000)
		for {
			n, cm, src, err := p4.ReadFrom(b)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(time.Second)
				continue
			}
			if cm == nil {
				continue
			}
			g.pass(ports, cm.IfIndex, src, b[:n], func(i net.Interface) error {
				_, err := p4.WriteTo(b[:n], &ipv4.ControlMessage{IfIndex: i.Index}, &net.UDPAddr{IP: group4, Port: port})
				return err
			})
		}
	}()
	// IPv6 is extra: without it, discovery over IPv4 goes on.
	c6, err := lc.ListenPacket(ctx, "udp6", fmt.Sprintf("[::]:%d", port))
	if err != nil {
		slog.Warn("no device discovery over IPv6", "error", err)
		return nil
	}
	p6 := ipv6.NewPacketConn(c6)
	for _, i := range ports {
		if err := p6.JoinGroup(&i, &net.UDPAddr{IP: group6}); err != nil {
			slog.Warn("no device discovery over IPv6", "interface", i.Name, "error", err)
		}
	}
	_ = p6.SetControlMessage(ipv6.FlagInterface, true)
	_ = p6.SetMulticastLoopback(false)
	_ = p6.SetMulticastHopLimit(255)
	go func() { <-ctx.Done(); c6.Close() }()
	go func() {
		b := make([]byte, 9000)
		for {
			n, cm, src, err := p6.ReadFrom(b)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(time.Second)
				continue
			}
			if cm == nil {
				continue
			}
			g.pass(ports, cm.IfIndex, src, b[:n], func(i net.Interface) error {
				_, err := p6.WriteTo(b[:n], &ipv6.ControlMessage{IfIndex: i.Index}, &net.UDPAddr{IP: group6, Port: port, Zone: i.Name})
				return err
			})
		}
	}()
	return nil
}

func (g *guard) pass(ports []net.Interface, in int, src net.Addr, b []byte, send func(net.Interface) error) {
	if !slices.ContainsFunc(ports, func(i net.Interface) bool { return i.Index == in }) || len(b) < 12 || own(src) || g.returned(in, b) {
		return
	}
	for _, i := range ports {
		if i.Index == in {
			continue
		}
		g.add(i.Index, b)
		if err := send(i); err != nil {
			slog.Debug("discovery packet not passed on", "interface", i.Name, "error", err)
		}
	}
}
