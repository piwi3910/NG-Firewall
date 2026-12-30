package accelerate

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// tcpFastopenNoCookie is missing in the package unix.
const tcpFastopenNoCookie = 34

// keepAlive finds connections whose other end is gone, without waking devices
// often.
var keepAlive = net.KeepAliveConfig{Enable: true, Idle: 5 * time.Minute, Interval: 30 * time.Second, Count: 6}

func control(c syscall.RawConn, f func(fd int) error) error {
	var err error
	if cerr := c.Control(func(fd uintptr) { err = f(int(fd)) }); cerr != nil {
		return cerr
	}
	return err
}

func unmap(a net.Addr) netip.AddrPort {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	p := t.AddrPort()
	return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "tcp4"
	}
	return "tcp6"
}

// transparent lets a socket use addresses of others.
func transparent(fd int, v4 bool) error {
	level, opt := unix.SOL_IP, unix.IP_TRANSPARENT
	if !v4 {
		level, opt = unix.SOL_IPV6, unix.IPV6_TRANSPARENT
	}
	return errors.Join(unix.SetsockoptInt(fd, level, opt, 1), unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1))
}

// forLine prepares a socket for the way to another site.
func forLine(fd int, v4 bool, way uint32) error {
	level, opt := unix.SOL_IP, unix.IP_TOS
	if !v4 {
		level, opt = unix.SOL_IPV6, unix.IPV6_TCLASS
	}
	// Without BBR it works too, only slower.
	_ = unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, "bbr")
	return errors.Join(transparent(fd, v4), unix.SetsockoptInt(fd, level, opt, Tag<<2),
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(MarkLine|way)))
}

func setMark(c *net.TCPConn, mark uint32) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	return control(raw, func(fd int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)) })
}

// listen waits on a local port for connections that the rules send there,
// whatever address they are for.
func listen(ctx context.Context, address string, port int, line bool) (net.Listener, error) {
	v4 := netip.MustParseAddr(address).Is4()
	lc := net.ListenConfig{KeepAliveConfig: keepAlive, Control: func(_, _ string, c syscall.RawConn) error {
		return control(c, func(fd int) error {
			if !line {
				return transparent(fd, v4)
			}
			// The first packet may have data. Both ends know each other, so no
			// cookie is needed for that.
			_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_FASTOPEN, 1024)
			_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, tcpFastopenNoCookie, 1)
			return forLine(fd, v4, 0)
		})
	}}
	lc.SetMultipathTCP(false)
	return lc.Listen(ctx, family(netip.MustParseAddr(address)), net.JoinHostPort(address, strconv.Itoa(port)))
}

// anyPort calls dial with the port of from, or another one if that is still
// in use by an earlier connection.
func anyPort(from netip.AddrPort, dial func(from netip.AddrPort) (*net.TCPConn, error)) (*net.TCPConn, error) {
	c, err := dial(from)
	if errors.Is(err, unix.EADDRINUSE) || errors.Is(err, unix.EADDRNOTAVAIL) {
		return dial(netip.AddrPortFrom(from.Addr(), 0))
	}
	return c, err
}

// dialLine opens a connection to the proxy of the site that has to. It returns
// at once. The connection begins with the first write.
func dialLine(ctx context.Context, from, to netip.AddrPort, way uint32) (*net.TCPConn, error) {
	return anyPort(from, func(from netip.AddrPort) (*net.TCPConn, error) {
		d := net.Dialer{Timeout: connectWithin, KeepAliveConfig: keepAlive, LocalAddr: net.TCPAddrFromAddrPort(from),
			Control: func(_, _ string, c syscall.RawConn) error {
				return control(c, func(fd int) error {
					_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, tcpFastopenNoCookie, 1)
					_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1)
					_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_SYNCNT, 4)
					return forLine(fd, to.Addr().Is4(), way)
				})
			}}
		d.SetMultipathTCP(false)
		c, err := d.DialContext(ctx, family(to.Addr()), to.String())
		if err != nil {
			return nil, err
		}
		return c.(*net.TCPConn), nil
	})
}

func sockaddr(a netip.AddrPort) unix.Sockaddr {
	if a.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(a.Port()), Addr: a.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}
}

// startConnect makes a socket in the network of the calling thread and begins
// to connect it, without waiting.
func startConnect(from, to netip.AddrPort) (int, error) {
	domain, v4 := unix.AF_INET6, to.Addr().Is4()
	if v4 {
		domain = unix.AF_INET
	}
	fd, err := unix.Socket(domain, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return -1, err
	}
	if err = transparent(fd, v4); err == nil {
		if err = unix.Bind(fd, sockaddr(from)); err == nil {
			if err = unix.Connect(fd, sockaddr(to)); err == unix.EINPROGRESS {
				err = nil
			}
		}
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// connected turns a socket of startConnect into a connection once it is one.
func connected(fd int) (*net.TCPConn, error) {
	f := os.NewFile(uintptr(fd), "connection")
	x, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	c := x.(*net.TCPConn)
	raw, err := c.SyscallConn()
	if err == nil {
		_ = c.SetWriteDeadline(time.Now().Add(connectWithin))
		var failed error
		err = raw.Write(func(fd uintptr) bool {
			var code int
			if code, failed = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR); failed == nil && code != 0 {
				failed = unix.Errno(code)
			}
			if failed != nil {
				return true
			}
			_, e := unix.Getpeername(int(fd))
			return e == nil
		})
		err = errors.Join(err, failed)
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetWriteDeadline(time.Time{})
	_ = c.SetNoDelay(true)
	_ = c.SetKeepAliveConfig(keepAlive)
	return c, nil
}
