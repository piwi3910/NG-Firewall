// Package classify gives the first packets of connections to the classifier
// and tells the firewall rules which app it found.
package classify

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"golang.org/x/sys/unix"
)

// The parts of linux/netfilter/nfnetlink_queue.h that are needed here.
const (
	subsysQueue = 3
	msgPacket   = 0
	msgVerdict  = 1
	msgConfig   = 2

	attrHeader  = 1 // of a packet
	attrVerdict = 2
	attrMark    = 3
	attrPayload = 10

	cfgCommand = 1
	cfgParams  = 2
	cfgLength  = 3
	cfgMask    = 4
	cfgFlags   = 5

	flagGSO = 4

	accept = 1
	repeat = 4

	copyBytes    = 4096
	kernelBuffer = 4 << 20
)

func pad(n int) int { return (n + 3) &^ 3 }

func attribute(b []byte, typ uint16, data []byte) []byte {
	b = binary.NativeEndian.AppendUint16(b, uint16(4+len(data)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, data...)
	return append(b, make([]byte, pad(len(data))-len(data))...)
}

// message starts a netlink message for a queue. finish sets its length.
func message(kind uint16, flags uint16, queue uint16) []byte {
	b := make([]byte, 20)
	binary.NativeEndian.PutUint16(b[4:], subsysQueue<<8|kind)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|flags)
	binary.BigEndian.PutUint16(b[18:], queue)
	return b
}

func finish(b []byte) []byte {
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	return b
}

type queue struct {
	fd     int
	number uint16
}

func openQueue(number uint16) (*queue, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return nil, err
	}
	q := &queue{fd, number}
	be := binary.BigEndian
	steps := [][]byte{
		attribute(nil, cfgCommand, []byte{1, 0, 0, 0}), // bind
		attribute(nil, cfgParams, append(be.AppendUint32(nil, copyBytes), 2)),
		attribute(attribute(nil, cfgFlags, be.AppendUint32(nil, flagGSO)), cfgMask, be.AppendUint32(nil, flagGSO)),
		attribute(nil, cfgLength, be.AppendUint32(nil, 8192)),
	}
	err = errors.Join(
		unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}),
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, kernelBuffer),
		// Lost packets are sent again by their owners.
		unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_NO_ENOBUFS, 1),
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}))
	for _, s := range steps {
		if err == nil {
			err = q.configure(s)
		}
	}
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("queue %d: %w", number, err)
	}
	return q, nil
}

func (q *queue) send(b []byte) error {
	return unix.Sendto(q.fd, finish(b), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

func (q *queue) configure(attrs []byte) error {
	if err := q.send(append(message(msgConfig, unix.NLM_F_ACK, q.number), attrs...)); err != nil {
		return err
	}
	in := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(q.fd, in, 0)
		if err != nil {
			return err
		}
		for kind, body := range messages(in[:n]) {
			if kind == unix.NLMSG_ERROR && len(body) >= 4 {
				if code := int32(binary.NativeEndian.Uint32(body)); code != 0 {
					return unix.Errno(-code)
				}
				return nil
			}
		}
	}
}

// messages walks over the messages in b.
func messages(b []byte) func(func(uint16, []byte) bool) {
	return func(yield func(uint16, []byte) bool) {
		for len(b) >= 16 {
			n := int(binary.NativeEndian.Uint32(b))
			if n < 16 || n > len(b) || !yield(binary.NativeEndian.Uint16(b[4:]), b[16:n]) {
				return
			}
			b = b[min(pad(n), len(b)):]
		}
	}
}

type packet struct {
	id   uint32
	mark uint32
	data []byte
}

func parse(b []byte) (p packet, ok bool) {
	if len(b) < 4 {
		return p, false
	}
	for b = b[4:]; len(b) >= 4; {
		n := int(binary.NativeEndian.Uint16(b))
		if n < 4 || n > len(b) {
			break
		}
		v := b[4:n]
		switch binary.NativeEndian.Uint16(b[2:]) & 0x3fff {
		case attrHeader:
			if len(v) >= 4 {
				p.id, ok = binary.BigEndian.Uint32(v), true
			}
		case attrMark:
			if len(v) >= 4 {
				p.mark = binary.BigEndian.Uint32(v)
			}
		case attrPayload:
			p.data = v
		}
		b = b[min(pad(n), len(b)):]
	}
	return p, ok
}

func (q *queue) verdict(id, verdict, mark uint32) error {
	b := message(msgVerdict, 0, q.number)
	b = attribute(b, attrVerdict, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, verdict), id))
	return q.send(attribute(b, attrMark, binary.BigEndian.AppendUint32(nil, mark)))
}

// run answers packets until ctx ends.
func (q *queue) run(ctx context.Context, judge func(mark uint32, data []byte) (verdict, newMark uint32)) error {
	defer unix.Close(q.fd)
	in := make([]byte, 1<<17)
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(q.fd, in, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		} else if errors.Is(err, unix.ENOBUFS) {
			slog.Warn("too many new connections, some packets were lost")
			continue
		} else if err != nil {
			return err
		}
		for kind, body := range messages(in[:n]) {
			if kind != subsysQueue<<8|msgPacket {
				continue
			}
			p, ok := parse(body)
			if !ok {
				continue
			}
			v, mark := judge(p.mark, p.data)
			if err := q.verdict(p.id, v, mark); err != nil && !errors.Is(err, unix.ENOENT) {
				slog.Warn("cannot answer the kernel", "error", err)
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	return nil
}
