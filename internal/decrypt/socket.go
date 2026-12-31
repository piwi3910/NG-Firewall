package decrypt

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	soOriginalDst = 80 // the same number for IPv4 and IPv6
	connectWithin = 10 * time.Second
	// clearTimeout ends a connection when intrusion prevention stops it.
	clearTimeout = 20 * time.Second
)

func control(c syscall.RawConn, f func(fd int) error) error {
	var err error
	if cerr := c.Control(func(fd uintptr) { err = f(int(fd)) }); cerr != nil {
		return cerr
	}
	return err
}

// OriginalDest returns where a client wanted to go before a rule sent it here.
func OriginalDest(c *net.TCPConn) (netip.AddrPort, error) { return originalDest(c) }

// originalDest returns where a client wanted to go before a rule sent it here.
func originalDest(c *net.TCPConn) (netip.AddrPort, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	v6 := unmap(c.LocalAddr()).Addr().Is6()
	var out netip.AddrPort
	err = control(raw, func(fd int) error {
		level := unix.SOL_IP
		if v6 {
			level = unix.SOL_IPV6
		}
		var b [28]byte // struct sockaddr_in6, which is larger than sockaddr_in
		size := uint32(len(b))
		if _, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), uintptr(level), soOriginalDst, uintptr(unsafe.Pointer(&b)), uintptr(unsafe.Pointer(&size)), 0); e != 0 {
			return e
		}
		a := netip.AddrFrom4([4]byte(b[4:8]))
		if v6 {
			a = netip.AddrFrom16([16]byte(b[8:24]))
		}
		out = netip.AddrPortFrom(a, binary.BigEndian.Uint16(b[2:4]))
		return nil
	})
	return out, err
}

func unmap(a net.Addr) netip.AddrPort {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	p := t.AddrPort()
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
}

// transparent lets a socket use addresses of others, with a mark that keeps
// its packets on this machine.
func transparent(network string, mark uint32) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		return control(c, func(fd int) error {
			level, opt := unix.SOL_IP, unix.IP_TRANSPARENT
			if network == "tcp6" {
				level, opt = unix.SOL_IPV6, unix.IPV6_TRANSPARENT
			}
			return errors.Join(
				unix.SetsockoptInt(fd, level, opt, 1),
				unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1),
				unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)),
				unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(clearTimeout.Milliseconds())))
		})
	}
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "tcp4"
	}
	return "tcp6"
}

// listenClear waits for the other half of the proxy.
func listenClear(ctx context.Context, address string) (*net.TCPListener, error) {
	a, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, err
	}
	n := family(a.Addr())
	lc := net.ListenConfig{Control: transparent(n, Mark), KeepAlive: -1}
	lc.SetMultipathTCP(false)
	l, err := lc.Listen(ctx, n, address)
	if err != nil {
		return nil, err
	}
	return l.(*net.TCPListener), nil
}

// dialClear connects to the other half in the name of from. The kernel makes
// it look like a connection from there to the server.
func dialClear(ctx context.Context, from, to netip.AddrPort, mark uint32) (*net.TCPConn, error) {
	n := family(to.Addr())
	var c net.Conn
	var err error
	// The port can still be in use by an earlier connection.
	for _, port := range []uint16{from.Port(), 0} {
		d := net.Dialer{Timeout: connectWithin, KeepAlive: -1, Control: transparent(n, Mark|mark),
			LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(from.Addr(), port))}
		d.SetMultipathTCP(false)
		if c, err = d.DialContext(ctx, n, to.String()); err == nil {
			return c.(*net.TCPConn), nil
		}
		if !errors.Is(err, unix.EADDRINUSE) && !errors.Is(err, unix.EADDRNOTAVAIL) {
			break
		}
	}
	return nil, err
}

// visited lets a listener take connections to the addresses of others.
func visited(network, _ string, c syscall.RawConn) error {
	return control(c, func(fd int) error {
		if network == "tcp4" {
			return unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT, 1)
		}
		return unix.SetsockoptInt(fd, unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
	})
}

// Ports for connections to our own servers in the name of visitors. Few
// clients use them, so two connections hardly ever look the same.
const (
	firstVisitorPort = 1024
	visitorPorts     = 18_000
)

// dialAs connects to a server in the name of a visitor, so the server knows who
// asks. The answers come back here, because the rules find the socket.
func dialAs(ctx context.Context, from netip.Addr, to netip.AddrPort, mark uint32) (*net.TCPConn, error) {
	var err error
	for range 8 {
		d := net.Dialer{Timeout: connectWithin, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(from, uint16(firstVisitorPort+rand.IntN(visitorPorts))))}
		d.Control = func(network, address string, c syscall.RawConn) error {
			return errors.Join(visited(network, address, c), control(c, func(fd int) error {
				e := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				if mark != 0 {
					e = errors.Join(e, unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)))
				}
				return e
			}))
		}
		d.SetMultipathTCP(false)
		var c net.Conn
		if c, err = d.DialContext(ctx, family(to.Addr()), to.String()); err == nil {
			return c.(*net.TCPConn), nil
		}
		if !errors.Is(err, unix.EADDRINUSE) && !errors.Is(err, unix.EADDRNOTAVAIL) {
			break
		}
	}
	return nil, err
}

// towards returns our address on the way to a server.
func towards(to netip.AddrPort) string {
	c, err := net.Dial("udp", to.String()) // sends nothing
	if err != nil {
		return ""
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.AddrPort().Addr().Unmap().String()
	}
	return ""
}
