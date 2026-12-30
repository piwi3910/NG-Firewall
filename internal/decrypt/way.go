package decrypt

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"golang.org/x/sys/unix"
)

// Parts of linux/netfilter/nfnetlink_conntrack.h.
const (
	ctGet       = 1<<8 | 1 // the subsystem and the message
	ctOriginal  = 1
	ctMark      = 8
	tupleIP     = 1
	tupleProto  = 2
	protoNumber = 1
	protoSource = 2
	protoDest   = 3
	nested      = 0x8000
	headers     = 20 // struct nlmsghdr and struct nfgenmsg
)

func attribute(typ uint16, data ...[]byte) []byte {
	b := make([]byte, 4)
	for _, d := range data {
		b = append(b, d...)
	}
	binary.NativeEndian.PutUint16(b, uint16(len(b)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	return append(b, make([]byte, -len(b)&3)...)
}

func askMark(from, to netip.AddrPort) []byte {
	family, source, dest := byte(unix.AF_INET), uint16(1), uint16(2)
	if to.Addr().Is6() {
		family, source, dest = unix.AF_INET6, 3, 4
	}
	port := func(p uint16) []byte { return binary.BigEndian.AppendUint16(nil, p) }
	b := make([]byte, headers)
	binary.NativeEndian.PutUint16(b[4:], ctGet)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST)
	b[16] = family
	b = append(b, attribute(ctOriginal|nested,
		attribute(tupleIP|nested, attribute(source, from.Addr().AsSlice()), attribute(dest, to.Addr().AsSlice())),
		attribute(tupleProto|nested, attribute(protoNumber, []byte{unix.IPPROTO_TCP}), attribute(protoSource, port(from.Port())), attribute(protoDest, port(to.Port()))))...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

var errNoAnswer = errors.New("the connection table gave no usable answer")

func readMark(b []byte) (uint32, error) {
	if len(b) < headers {
		return 0, errNoAnswer
	}
	if binary.NativeEndian.Uint16(b[4:]) == unix.NLMSG_ERROR {
		return 0, unix.Errno(-int32(binary.NativeEndian.Uint32(b[16:])))
	}
	size := int(binary.NativeEndian.Uint32(b))
	if size < headers || size > len(b) {
		return 0, errNoAnswer
	}
	for b = b[headers:size]; len(b) >= 4; {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return 0, errNoAnswer
		}
		if binary.NativeEndian.Uint16(b[2:])&0x3fff == ctMark && n == 8 {
			return binary.BigEndian.Uint32(b[4:]), nil
		}
		b = b[min((n+3)&^3, len(b)):]
	}
	return 0, nil // the kernel leaves out a mark of zero
}

// connectionMark asks the kernel for the mark that the rules gave to the
// connection of a client.
func connectionMark(from, to netip.AddrPort) (uint32, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	if err := unix.Sendto(fd, askMark(from, to), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, err
	}
	b := make([]byte, 1<<14)
	n, _, err := unix.Recvfrom(fd, b, 0)
	if err != nil {
		return 0, err
	}
	return readMark(b[:n])
}

// way returns the mark that sends the proxy's own connection out the way that
// policy routes chose for the client's. A connection that came in through a way
// out has only its answers marked.
func (s Settings) way(from, to netip.AddrPort) (uint32, error) {
	if s.WayMask == 0 {
		return 0, nil
	}
	m, err := connectionMark(from, to)
	if err != nil || m&s.WayBack != 0 {
		return 0, err
	}
	return m & s.WayMask, nil
}
