package traffic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// The parts of linux/netfilter/nfnetlink_log.h that are needed here.
const (
	nfnlSubsysUlog = 4
	msgPacket      = 0
	msgConfig      = 1

	cfgCommand   = 1
	cfgMode      = 2
	cfgTimeout   = 4
	commandBind  = 1
	copyPacket   = 2
	attrMark     = 2
	attrInDev    = 4
	attrOutDev   = 5
	attrPayload  = 9
	attrPrefix   = 10
	snap         = 128
	kernelBuffer = 4 << 20
)

func pad(n int) int { return (n + 3) &^ 3 }

func attribute(typ uint16, data []byte) []byte {
	b := make([]byte, pad(4+len(data)))
	binary.NativeEndian.PutUint16(b, uint16(4+len(data)))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[4:], data)
	return b
}

// configure sends one setting of the log group and waits for the answer.
func configure(fd int, group uint16, attr []byte) error {
	b := make([]byte, 20, 20+len(attr))
	binary.NativeEndian.PutUint32(b, uint32(20+len(attr)))
	binary.NativeEndian.PutUint16(b[4:], nfnlSubsysUlog<<8|msgConfig)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
	b[16] = unix.AF_UNSPEC
	binary.BigEndian.PutUint16(b[18:], group)
	if err := unix.Sendto(fd, append(b, attr...), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	in := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, in, 0)
		if err != nil {
			return err
		}
		for m := in[:n]; len(m) >= 20; {
			size := int(binary.NativeEndian.Uint32(m))
			if size < 16 || size > len(m) {
				break
			}
			if binary.NativeEndian.Uint16(m[4:]) == unix.NLMSG_ERROR {
				if code := int32(binary.NativeEndian.Uint32(m[16:])); code != 0 {
					return unix.Errno(-code)
				}
				return nil
			}
			m = m[min(pad(size), len(m)):]
		}
	}
}

func listen(group uint16) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, snap)
	mode[4] = copyPacket
	timeout := make([]byte, 4)
	binary.BigEndian.PutUint32(timeout, 10) // hundredths of a second
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, kernelBuffer)
	// So the loop can notice that it has to end.
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	err = errors.Join(
		unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}),
		configure(fd, group, attribute(cfgCommand, []byte{commandBind})),
		configure(fd, group, attribute(cfgMode, mode)),
		configure(fd, group, attribute(cfgTimeout, timeout)))
	if err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// Policies adds an event for every connection that the firewall rules report
// to group, until ctx ends.
func (l *Log) Policies(ctx context.Context, group uint16) {
	var last string
	for ctx.Err() == nil {
		err := l.policies(ctx, group)
		if err != nil && err.Error() != last {
			last = err.Error()
			slog.Error("policies cannot be logged", "error", err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

func (l *Log) policies(ctx context.Context, group uint16) error {
	fd, err := listen(group)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	names := map[uint32]string{}
	named := time.Now()
	in := make([]byte, 1<<18)
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, in, 0)
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			l.Flush()
			continue
		case errors.Is(err, unix.ENOBUFS):
			continue // more than we can read; some events are lost
		case err != nil:
			return err
		}
		if time.Since(named) > 10*time.Second {
			clear(names) // interfaces can be made again with another number
			named = time.Now()
		}
		for m := in[:n]; len(m) >= 20; {
			size := int(binary.NativeEndian.Uint32(m))
			if size < 20 || size > len(m) {
				break
			}
			if binary.NativeEndian.Uint16(m[4:]) == nfnlSubsysUlog<<8|msgPacket {
				l.packet(m[20:size], names)
			}
			m = m[min(pad(size), len(m)):]
		}
	}
	return nil
}

func (l *Log) packet(attrs []byte, names map[uint32]string) {
	var prefix string
	var payload []byte
	var in, out, app string
	for len(attrs) >= 4 {
		size := int(binary.NativeEndian.Uint16(attrs))
		if size < 4 || size > len(attrs) {
			break
		}
		v := attrs[4:size]
		switch binary.NativeEndian.Uint16(attrs[2:]) & 0x3fff {
		case attrPrefix:
			prefix = strings.TrimRight(string(v), "\x00")
		case attrMark:
			if len(v) == 4 {
				app = l.app(binary.BigEndian.Uint32(v))
			}
		case attrPayload:
			payload = v
		case attrInDev:
			in = device(v, names)
		case attrOutDev:
			out = device(v, names)
		}
		attrs = attrs[min(pad(size), len(attrs)):]
	}
	w := strings.Fields(prefix)
	c, ok := parse(payload)
	if len(w) != 3 || !ok {
		return
	}
	if l.Arrived != nil {
		in = l.Arrived(in, c.Source)
	}
	if w[0] == render.ThreatPrefix {
		e := event(api.EventKindThreat, api.EventActionBlock, time.Now(), c)
		e.In, e.List, e.Listed = optional(in), optional(w[1]), model.Ptr(api.EventListedSource)
		way, passed := strings.CutSuffix(w[2], render.ThreatPassed)
		if passed {
			e.Action = model.Ptr(api.EventActionAlert)
		}
		if way == "out" {
			e.Listed = model.Ptr(api.EventListedDestination)
		}
		l.Add(e)
		if l.Threat != nil {
			l.Threat(e)
		}
		return
	}
	if w[0] == render.GuardPrefix {
		e := event(api.EventKindPolicy, api.EventActionDeny, time.Now(), c)
		e.Policy, e.In, e.Out, e.Limit = optional(w[1]), optional(in), optional(out), model.Ptr(api.EventLimit(w[2]))
		l.Add(e)
		return
	}
	policy := w[1]
	if policy == "-" {
		policy = ""
	}
	if (policy != "" || w[0] == "A") && w[0] != render.NotePrefix {
		l.Own(c, policy, w[2], in, out, app)
	}
	e := event(api.EventKindPolicy, api.EventAction(w[2]), time.Now(), c)
	e.Policy, e.In, e.Out = optional(policy), optional(in), optional(out)
	e.App = optional(app)
	l.follow(e, c)
	switch w[0] {
	case render.WebsitePrefix:
		// The classifier tells the name at about the same time.
		time.AfterFunc(hostDelay, func() {
			host := l.host(c)
			e.ServerName = optional(host)
			if l.Website != nil {
				filter, reason := l.Website(policy, host)
				e.WebFilter, e.Category = optional(filter), optional(reason)
			}
			l.Add(e)
		})
		return
	case "I":
		return
	case "d": // at the decrypting proxy, and not listed
		l.decide(c)
		return
	}
	if w[0] == "D" || w[0] == "A" { // A: the proxy also tells the policy
		l.decide(c, e)
		return
	}
	if l.All.Load() != nil {
		// The classifier tells the name of the server at about the same time.
		time.AfterFunc(hostDelay, func() {
			e.ServerName = optional(l.host(c))
			l.Add(e)
		})
		return
	}
	l.Add(e)
}

func device(v []byte, names map[uint32]string) string {
	if len(v) != 4 {
		return ""
	}
	i := binary.BigEndian.Uint32(v)
	name, ok := names[i]
	if !ok {
		if d, err := net.InterfaceByIndex(int(i)); err == nil {
			name = d.Name
		}
		names[i] = name
	}
	return name
}

var protocols = map[byte]string{1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 47: "gre", 50: "esp", 132: "sctp"}

// Protocol names a protocol the way the log does.
func Protocol(n byte) string {
	if s := protocols[n]; s != "" {
		return s
	}
	return fmt.Sprint(n)
}

// parse reads the connection from the start of an IP packet.
func parse(b []byte) (Conn, bool) {
	if len(b) < 20 {
		return Conn{}, false
	}
	var c Conn
	var proto byte
	var rest []byte
	switch b[0] >> 4 {
	case 4:
		proto = b[9]
		c.Source, c.Dest = netip.AddrFrom4([4]byte(b[12:16])).String(), netip.AddrFrom4([4]byte(b[16:20])).String()
		if first := binary.BigEndian.Uint16(b[6:])&0x1fff == 0; first {
			rest = b[min(int(b[0]&15)*4, len(b)):]
		}
	case 6:
		if len(b) < 40 {
			return Conn{}, false
		}
		proto = b[6]
		c.Source, c.Dest = netip.AddrFrom16([16]byte(b[8:24])).String(), netip.AddrFrom16([16]byte(b[24:40])).String()
		rest = b[40:]
	default:
		return Conn{}, false
	}
	c.Protocol = Protocol(proto)
	if (proto == 6 || proto == 17 || proto == 132) && len(rest) >= 4 {
		c.SrcPort, c.DstPort = int(binary.BigEndian.Uint16(rest)), int(binary.BigEndian.Uint16(rest[2:]))
	}
	return c, true
}
