// Package mld passes IPv6 multicast, such as television, from a provider to
// the receivers that ask for it (an MLD proxy, RFC 4605). igmpproxy does the
// same for IPv4. The kernel forwards the packets, and policies decide about
// them like about any other.
package mld

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// Numbers of linux/mroute6.h and linux/in.h.
const (
	mrtInit     = 200
	mrtAddMif   = 202
	mrtAddMfc   = 204
	mrtDelMfc   = 205
	joinGroup   = 42
	leaveGroup  = 45
	joinSource  = 46
	leaveSource = 47
	noRoute     = 1 // the kernel asks where a packet goes

	// keep is how long the kernel drops a sender that nobody wants, before it
	// asks again.
	keep = time.Minute
	// mostRoutes limits what senders can fill.
	mostRoutes = 2000
)

// flow is what the kernel knows about a sender of a group.
type flow struct {
	from  int   // port the packets come from
	to    []int // none while nobody wants them
	since time.Time
}

// Proxy runs while a configuration asks for it.
type Proxy struct {
	key    string
	stop   context.CancelFunc
	done   chan struct{}
	failed string
}

// Follow starts, stops or restarts the proxy to match c.
func (p *Proxy) Follow(ctx context.Context, c model.Config) {
	up, down := render.TelevisionPorts(c)
	var ports []net.Interface
	if up != "" && model.Bool(c.IgmpProxy.Ipv6) {
		for _, n := range append([]string{up}, down...) {
			i, err := net.InterfaceByName(n)
			if err != nil || i.Flags&net.FlagUp == 0 {
				if n == up {
					break
				}
				continue
			}
			ports = append(ports, *i)
		}
	}
	key := ""
	if len(ports) > 1 {
		for _, i := range ports {
			key += fmt.Sprint(i.Index, i.Name, ";")
		}
	}
	if key == p.key {
		return
	}
	if p.stop != nil {
		p.stop()
		<-p.done // there can be one in the kernel
		p.stop = nil
	}
	p.key = key
	if key == "" {
		return
	}
	x, err := open(ports[0], ports[1:])
	if err != nil {
		p.key = "" // try again
		if p.failed != err.Error() {
			slog.Error("IPv6 television does not work", "error", err)
			p.failed = err.Error()
		}
		return
	}
	p.failed = ""
	sub, stop := context.WithCancel(ctx)
	p.stop, p.done = stop, make(chan struct{})
	go func() {
		defer close(p.done)
		x.run(sub)
	}()
}

type proxy struct {
	fd     int // talks to receivers and to the kernel
	joins  int // is a member of the groups at the provider
	ports  []net.Interface
	table  table
	joined []want
	routes map[want]flow
}

func open(up net.Interface, down []net.Interface) (*proxy, error) {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	if err != nil {
		return nil, err
	}
	joins, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	x := &proxy{fd: fd, joins: joins, ports: append([]net.Interface{up}, down...), table: table{}, routes: map[want]flow{}}
	fail := func(what string, err error) (*proxy, error) {
		x.close()
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, mrtInit, 1); err != nil {
		return fail("forwarding IPv6 multicast", err)
	}
	for n, i := range x.ports {
		b := make([]byte, 12) // struct mif6ctl
		binary.NativeEndian.PutUint16(b, uint16(n))
		b[3] = 1 // threshold
		binary.NativeEndian.PutUint16(b[4:], uint16(i.Index))
		if err := set(fd, mrtAddMif, b); err != nil {
			return fail("adding "+i.Name, err)
		}
		if n > 0 {
			if err := set(fd, joinGroup, request(i.Index, netip.MustParseAddr("ff02::16"))); err != nil {
				return fail("listening on "+i.Name, err)
			}
		}
	}
	// Every message about groups carries the router alert option.
	alert := []byte{0, 0, 5, 2, 0, 0, 1, 0}
	for what, err := range map[string]error{
		"router alert": set(fd, unix.IPV6_HOPOPTS, alert),
		"hop limit":    unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 1),
		"loop":         unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_LOOP, 0),
		"packet info":  unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1),
		"time limit":   unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 500_000}),
	} {
		if err != nil {
			return fail(what, err)
		}
	}
	return x, nil
}

func (x *proxy) close() {
	unix.Close(x.fd) // the kernel forgets all routes
	unix.Close(x.joins)
}

func (x *proxy) run(ctx context.Context) {
	defer x.close()
	b, oob := make([]byte, 65536), make([]byte, 256)
	// Ask more often at first, for receivers that are there already.
	next, asked := time.Now(), 0
	for ctx.Err() == nil {
		now := time.Now()
		if !now.Before(next) {
			for _, i := range x.ports[1:] {
				x.ask(i, netip.Addr{})
			}
			if asked++; asked < 3 {
				next = now.Add(every / 4)
			} else {
				next = now.Add(every)
			}
		}
		n, on, _, from, err := unix.Recvmsg(x.fd, b, oob, 0)
		switch {
		case err == unix.EAGAIN || err == unix.EINTR:
		case err != nil:
			slog.Error("IPv6 television stopped", "error", err)
			return
		case n >= 40 && b[0] == 0:
			x.asked(b[:n], now)
		case n >= 8:
			a, _ := from.(*unix.SockaddrInet6)
			if a == nil || !netip.AddrFrom16(a.Addr).IsLinkLocalUnicast() {
				break
			}
			if at := slices.IndexFunc(x.ports, func(i net.Interface) bool { return i.Index == arrived(oob[:on]) }); at > 0 {
				for _, g := range x.table.take(at, b[:n], now) {
					x.ask(x.ports[at], g)
				}
			}
		}
		x.table.expire(now)
		x.update(now)
	}
}

// ask sends a question to receivers.
func (x *proxy) ask(i net.Interface, group netip.Addr) {
	to := netip.MustParseAddr("ff02::1")
	if group.IsValid() {
		to = group
	}
	info := make([]byte, unix.CmsgSpace(unix.SizeofInet6Pktinfo))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&info[0]))
	h.Level, h.Type = unix.IPPROTO_IPV6, unix.IPV6_PKTINFO
	h.SetLen(unix.CmsgLen(unix.SizeofInet6Pktinfo))
	binary.NativeEndian.PutUint32(info[unix.CmsgLen(16):], uint32(i.Index))
	if err := unix.Sendmsg(x.fd, question(group), info, &unix.SockaddrInet6{Addr: to.As16(), ZoneId: uint32(i.Index)}, 0); err != nil {
		slog.Debug("asking for television receivers", "interface", i.Name, "error", err)
	}
}

// asked answers the kernel, which holds the first packet of a sender. It asks
// only once, and waits for no more than ten answers, so every question gets one.
func (x *proxy) asked(b []byte, now time.Time) {
	if b[1] != noRoute || len(x.routes) >= mostRoutes {
		return
	}
	w := want{group: netip.AddrFrom16([16]byte(b[24:40])), source: netip.AddrFrom16([16]byte(b[8:24]))}
	f := flow{from: int(binary.NativeEndian.Uint16(b[2:])), since: now}
	if f.from == 0 {
		f.to = x.table.to(w.group, w.source)
	}
	x.route(w, f)
}

// update makes the kernel do what the receivers want now.
func (x *proxy) update(now time.Time) {
	wants := x.table.all()
	// Leave first, because the number of senders per group is limited.
	x.joined = slices.DeleteFunc(x.joined, func(w want) bool {
		if slices.Contains(wants, w) {
			return false
		}
		x.member(w, leaveGroup, leaveSource)
		return true
	})
	for _, w := range wants {
		if !slices.Contains(x.joined, w) && x.member(w, joinGroup, joinSource) {
			x.joined = append(x.joined, w)
		}
	}
	for w, f := range x.routes {
		var to []int
		if f.from == 0 {
			to = x.table.to(w.group, w.source)
		}
		if !slices.Equal(f.to, to) {
			x.route(w, flow{from: f.from, to: to, since: now})
		} else if len(to) == 0 && now.Sub(f.since) > keep {
			if err := set(x.fd, mrtDelMfc, route(w, f)); err != nil {
				slog.Debug("removing a multicast route", "error", err)
			}
			delete(x.routes, w)
		}
	}
}

func (x *proxy) member(w want, group, source int) bool {
	b, option := request(x.ports[0].Index, w.group), group
	if w.source.IsValid() {
		b, option = append(b, address(w.source, 128)...), source
	}
	if err := set(x.joins, option, b); err != nil {
		slog.Debug("asking the provider for television", "group", w.group, "error", err)
		return false
	}
	return true
}

func (x *proxy) route(w want, f flow) {
	if err := set(x.fd, mrtAddMfc, route(w, f)); err != nil {
		slog.Warn("cannot forward multicast", "group", w.group, "error", err)
		return
	}
	x.routes[w] = f
}

// route is a struct mf6cctl.
func route(w want, f flow) []byte {
	b := append(address(w.source, 28), address(w.group, 28)...)
	b = append(b, make([]byte, 4+32)...)
	binary.NativeEndian.PutUint16(b[56:], uint16(f.from))
	for _, n := range f.to {
		// The set is made of 32 bit numbers.
		at := 60 + n/32*4
		binary.NativeEndian.PutUint32(b[at:], binary.NativeEndian.Uint32(b[at:])|1<<(n%32))
	}
	return b
}

// request is a struct group_req.
func request(iface int, group netip.Addr) []byte {
	b := make([]byte, 8)
	binary.NativeEndian.PutUint32(b, uint32(iface))
	return append(b, address(group, 128)...)
}

// address is a struct sockaddr_in6 with room for size bytes.
func address(a netip.Addr, size int) []byte {
	b := make([]byte, size)
	binary.NativeEndian.PutUint16(b, unix.AF_INET6)
	x := a.As16()
	copy(b[8:], x[:])
	return b
}

func set(fd, option int, b []byte) error {
	return os.NewSyscallError("setsockopt", unix.SetsockoptString(fd, unix.IPPROTO_IPV6, option, string(b)))
}

// arrived finds the interface of a packet.
func arrived(oob []byte) int {
	ms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range ms {
		if m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= 20 {
			return int(binary.NativeEndian.Uint32(m.Data[16:]))
		}
	}
	return 0
}
