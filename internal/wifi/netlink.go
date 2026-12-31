package wifi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// conn talks to nl80211, the part of the kernel that knows Wi-Fi cards.
type conn struct {
	fd     int
	seq    uint32
	family uint16
	groups map[string]uint32
}

// attr is an attribute of a message to the kernel.
type attr struct {
	kind uint16
	data []byte
}

func u32(kind uint16, v uint32) attr  { return attr{kind, binary.NativeEndian.AppendUint32(nil, v)} }
func text(kind uint16, s string) attr { return attr{kind, append([]byte(s), 0)} }

// attrs are the attributes of an answer by their number.
type attrs map[uint16][]byte

// parse reads attributes. Nested ones are read again by the caller.
func parse(b []byte) attrs {
	out := attrs{}
	for _, a := range items(b) {
		out[a.kind] = a.data
	}
	return out
}

// items reads attributes in their order, for lists.
func items(b []byte) []attr {
	var out []attr
	for len(b) >= unix.NLA_HDRLEN {
		n := int(binary.NativeEndian.Uint16(b))
		if n < unix.NLA_HDRLEN || n > len(b) {
			break
		}
		out = append(out, attr{binary.NativeEndian.Uint16(b[2:]) &^ (unix.NLA_F_NESTED | unix.NLA_F_NET_BYTEORDER), b[unix.NLA_HDRLEN:n]})
		b = b[min(len(b), (n+3)&^3):]
	}
	return out
}

func (a attrs) has(k uint16) bool { _, ok := a[k]; return ok }

func (a attrs) num(k uint16) uint32 {
	switch b := a[k]; {
	case len(b) >= 4:
		return binary.NativeEndian.Uint32(b)
	case len(b) >= 2:
		return uint32(binary.NativeEndian.Uint16(b))
	case len(b) == 1:
		return uint32(b[0])
	}
	return 0
}

func (a attrs) text(k uint16) string {
	b := a[k]
	for len(b) > 0 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return string(b)
}

func pack(as []attr) []byte {
	var out []byte
	for _, a := range as {
		out = binary.NativeEndian.AppendUint16(out, uint16(unix.NLA_HDRLEN+len(a.data)))
		out = binary.NativeEndian.AppendUint16(out, a.kind)
		out = append(out, a.data...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	return out
}

// errNoWifi says that no driver of a Wi-Fi card was loaded.
var errNoWifi = errors.New("this machine has no Wi-Fi card that works")

func dial() (*conn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_GENERIC)
	if err != nil {
		return nil, err
	}
	c := &conn{fd: fd, family: unix.GENL_ID_CTRL, groups: map[string]uint32{}}
	err = errors.Join(unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}), c.patience(5*time.Second))
	if err != nil {
		c.close()
		return nil, err
	}
	all, err := c.ask(unix.CTRL_CMD_GETFAMILY, 0, text(unix.CTRL_ATTR_FAMILY_NAME, "nl80211"))
	if err != nil || len(all) == 0 {
		c.close()
		if err == nil || errors.Is(err, unix.ENOENT) {
			err = errNoWifi
		}
		return nil, err
	}
	c.family = uint16(all[0].num(unix.CTRL_ATTR_FAMILY_ID))
	for _, g := range items(all[0][unix.CTRL_ATTR_MCAST_GROUPS]) {
		x := parse(g.data)
		c.groups[x.text(unix.CTRL_ATTR_MCAST_GRP_NAME)] = x.num(unix.CTRL_ATTR_MCAST_GRP_ID)
	}
	return c, nil
}

func (c *conn) close() { _ = unix.Close(c.fd) }

func (c *conn) patience(d time.Duration) error {
	t := unix.NsecToTimeval(d.Nanoseconds())
	return unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &t)
}

// message is an answer or an event.
type message struct {
	command uint8
	attrs
}

// ask sends a command and returns all answers.
func (c *conn) ask(command uint8, flags uint16, as ...attr) ([]attrs, error) {
	c.seq++
	body := append([]byte{command, 1, 0, 0}, pack(as)...)
	var b []byte
	b = binary.NativeEndian.AppendUint32(b, uint32(unix.NLMSG_HDRLEN+len(body)))
	b = binary.NativeEndian.AppendUint16(b, c.family)
	b = binary.NativeEndian.AppendUint16(b, unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	b = binary.NativeEndian.AppendUint32(b, c.seq)
	b = append(binary.NativeEndian.AppendUint32(b, 0), body...)
	if err := unix.Sendto(c.fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []attrs
	for {
		ms, done, err := c.read(c.seq)
		for _, m := range ms {
			out = append(out, m.attrs)
		}
		if done || err != nil {
			return out, err
		}
	}
}

// read takes one packet with answers to seq, or with events for 0.
func (c *conn) read(seq uint32) (out []message, done bool, err error) {
	b := make([]byte, 1<<16)
	n, _, err := unix.Recvfrom(c.fd, b, 0)
	if err != nil {
		if errors.Is(err, unix.EAGAIN) {
			err = errors.New("the Wi-Fi card does not answer")
		}
		return nil, false, err
	}
	for b = b[:n]; len(b) >= unix.NLMSG_HDRLEN; {
		size := int(binary.NativeEndian.Uint32(b))
		if size < unix.NLMSG_HDRLEN || size > len(b) {
			return out, false, errors.New("the kernel sent an answer that makes no sense")
		}
		kind, of, body := binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint32(b[8:]), b[unix.NLMSG_HDRLEN:size]
		b = b[min(len(b), (size+3)&^3):]
		if of != seq {
			continue
		}
		switch {
		case kind == unix.NLMSG_DONE || kind == unix.NLMSG_ERROR:
			if len(body) >= 4 {
				if no := int32(binary.NativeEndian.Uint32(body)); no < 0 {
					return out, true, unix.Errno(-no)
				}
			}
			// A list ends with DONE, and everything else with an empty error.
			return out, true, nil
		case len(body) >= unix.GENL_HDRLEN:
			out = append(out, message{body[0], parse(body[unix.GENL_HDRLEN:])})
		}
	}
	return out, false, nil
}

// events lets c also receive the events of a group.
func (c *conn) events(group string) error {
	id, ok := c.groups[group]
	if !ok {
		return fmt.Errorf("the kernel has no events about %s", group)
	}
	return unix.SetsockoptInt(c.fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, int(id))
}
