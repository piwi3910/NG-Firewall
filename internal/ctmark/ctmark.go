// Package ctmark asks the kernel for what the firewall rules noted on a connection.
package ctmark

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
	ctReply     = 2
	ctMark      = 8
	ctLabels    = 22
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

func ask(tuple uint16, protocol uint8, from, to netip.AddrPort) []byte {
	family, source, dest := byte(unix.AF_INET), uint16(1), uint16(2)
	if to.Addr().Is6() {
		family, source, dest = unix.AF_INET6, 3, 4
	}
	port := func(p uint16) []byte { return binary.BigEndian.AppendUint16(nil, p) }
	b := make([]byte, headers)
	binary.NativeEndian.PutUint16(b[4:], ctGet)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST)
	b[16] = family
	b = append(b, attribute(tuple|nested,
		attribute(tupleIP|nested, attribute(source, from.Addr().AsSlice()), attribute(dest, to.Addr().AsSlice())),
		attribute(tupleProto|nested, attribute(protoNumber, []byte{protocol}), attribute(protoSource, port(from.Port())), attribute(protoDest, port(to.Port()))))...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

var errNoAnswer = errors.New("the connection table gave no usable answer")

// Marks is what the rules put on a connection.
type Marks struct {
	Mark   uint32
	Labels []byte
}

// Has reports whether the connection has a label.
func (m Marks) Has(label int) bool {
	return label/8 < len(m.Labels) && m.Labels[label/8]&(1<<(label%8)) != 0
}

func readMarks(b []byte) (m Marks, err error) {
	if len(b) < headers {
		return m, errNoAnswer
	}
	if binary.NativeEndian.Uint16(b[4:]) == unix.NLMSG_ERROR {
		return m, unix.Errno(-int32(binary.NativeEndian.Uint32(b[16:])))
	}
	size := int(binary.NativeEndian.Uint32(b))
	if size < headers || size > len(b) {
		return m, errNoAnswer
	}
	for b = b[headers:size]; len(b) >= 4; {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			return m, errNoAnswer
		}
		switch typ := binary.NativeEndian.Uint16(b[2:]) & 0x3fff; {
		case typ == ctMark && n == 8:
			m.Mark = binary.BigEndian.Uint32(b[4:])
		case typ == ctLabels:
			m.Labels = b[4:n]
		}
		b = b[min((n+3)&^3, len(b)):]
	}
	return m, nil // the kernel leaves out what is zero
}

// Of returns the marks of the TCP connection that a client at from made to to.
func Of(from, to netip.AddrPort) (Marks, error) {
	return get(ask(ctOriginal, unix.IPPROTO_TCP, from, to))
}

// OfAnswers does the same for the connection whose answers go from from to to.
// That finds it also when its addresses were translated.
func OfAnswers(from, to netip.AddrPort) (Marks, error) {
	return get(ask(ctReply, unix.IPPROTO_TCP, from, to))
}

func get(request []byte) (m Marks, err error) {
	fd, err := open()
	if err != nil {
		return m, err
	}
	defer unix.Close(fd)
	b, err := exchange(fd, request)
	if err != nil {
		return m, err
	}
	return readMarks(b)
}

func open() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err == nil {
		_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2})
	}
	return fd, err
}

func exchange(fd int, request []byte) ([]byte, error) {
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	b := make([]byte, 1<<14)
	n, _, err := unix.Recvfrom(fd, b, 0)
	return b[:max(n, 0)], err
}
