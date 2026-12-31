package hardware

import (
	"encoding/binary"
	"errors"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Questions to the kernel about network cards that no file answers.

var errNoAnswer = errors.New("the kernel did not answer")

// attributes splits a list of netlink attributes.
func attributes(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for len(b) >= 4 {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			break
		}
		out[binary.NativeEndian.Uint16(b[2:])&0x3fff] = b[4:n]
		b = b[min(len(b), (n+3)&^3):]
	}
	return out
}

// largest returns the largest packet that each interface can take, by name. An
// interface without a limit is left out.
func largest() (map[string]int, error) {
	b, err := syscall.NetlinkRIB(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWLINK || len(m.Data) < unix.SizeofIfInfomsg {
			continue
		}
		a := attributes(m.Data[unix.SizeofIfInfomsg:])
		if v := a[unix.IFLA_MAX_MTU]; len(v) >= 4 {
			if n := binary.NativeEndian.Uint32(v); n > 0 {
				out[unix.ByteSliceToString(a[unix.IFLA_IFNAME])] = int(n)
			}
		}
	}
	return out, nil
}

// ask sends one generic netlink request and returns the attributes of each answer.
func ask(fd int, family uint16, flags uint16, command byte, attribute []byte) ([]map[uint16][]byte, error) {
	b := make([]byte, 20, 20+len(attribute))
	b = append(b, attribute...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], family)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	b[16], b[17] = command, 1
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []map[uint16][]byte
	for {
		b := make([]byte, 64<<10)
		n, _, err := unix.Recvfrom(fd, b, 0)
		if err != nil {
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(b[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			switch {
			case m.Header.Type == unix.NLMSG_DONE:
				return out, nil
			case m.Header.Type == unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return nil, errNoAnswer
				}
				if e := int32(binary.NativeEndian.Uint32(m.Data)); e != 0 {
					return nil, unix.Errno(-e)
				}
				return out, nil
			case len(m.Data) >= 4:
				out = append(out, attributes(m.Data[4:]))
			}
		}
	}
}

// droppers returns the interfaces, by number, whose driver can run a program
// that drops packets before Linux handles them.
func droppers() (map[int]bool, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	limit := unix.NsecToTimeval(time.Second.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &limit); err != nil {
		return nil, err
	}
	name := make([]byte, 12) // an attribute with "netdev" and a zero, filled up to 4 bytes
	binary.NativeEndian.PutUint16(name, 11)
	binary.NativeEndian.PutUint16(name[2:], unix.CTRL_ATTR_FAMILY_NAME)
	copy(name[4:], "netdev")
	l, err := ask(fd, unix.GENL_ID_CTRL, 0, unix.CTRL_CMD_GETFAMILY, name)
	if err != nil {
		return nil, err
	}
	if len(l) == 0 || len(l[0][unix.CTRL_ATTR_FAMILY_ID]) < 2 {
		return nil, errNoAnswer
	}
	// See linux/netdev.h.
	const devGet, devIndex, devXDP, xdpBasic = 1, 1, 3, 1
	l, err = ask(fd, binary.NativeEndian.Uint16(l[0][unix.CTRL_ATTR_FAMILY_ID]), unix.NLM_F_DUMP, devGet, nil)
	if err != nil {
		return nil, err
	}
	out := map[int]bool{}
	for _, a := range l {
		if i, x := a[devIndex], a[devXDP]; len(i) >= 4 && len(x) >= 8 {
			out[int(binary.NativeEndian.Uint32(i))] = binary.NativeEndian.Uint64(x)&xdpBasic != 0
		}
	}
	return out, nil
}
