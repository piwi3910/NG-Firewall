package telemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

// The parts of linux/netfilter/nfnetlink_conntrack.h that are needed here.
const (
	subsysConntrack = 1
	ctNew           = subsysConntrack<<8 | 0
	ctGet           = subsysConntrack<<8 | 1
	ctDelete        = subsysConntrack<<8 | 2
	groupDestroy    = 3

	ctaTupleOrig     = 1
	ctaTupleReply    = 2
	ctaCountersOrig  = 9
	ctaCountersReply = 10
	ctaID            = 12
	ctaZone          = 18
	ctaTimestamp     = 20
)

// reportEvery is how often a connection that goes on is reported.
const reportEvery = time.Minute

// Tuple identifies one direction of a connection.
type Tuple struct {
	Protocol             byte
	Source, Dest         netip.Addr
	SourcePort, DestPort uint16
}

// Name is the name of the protocol.
func (t Tuple) Name() string { return traffic.Protocol(t.Protocol) }

// Count is an amount of traffic.
type Count struct{ Packets, Bytes uint64 }

// Flow tells about a connection. The first of two counts is what the side that
// began it sent, the second is what it received.
type Flow struct {
	Tuple, Reply Tuple
	Policy       string // empty when not known
	App          string // empty when not known
	Host         string // name of the server, empty when not known
	Action       string // of the policy, empty when not known
	Decryption   string // what the decrypting proxy did, and why
	Reason       string
	In, Out      string // interfaces, seen from the side that began it
	Began        time.Time
	Start, End   time.Time // the time that Delta is about
	Delta, Total [2]Count
	Ended        bool
}

// entry is one connection as the kernel describes it.
type entry struct {
	orig, reply Tuple
	zone        uint16
	id          uint32
	counts      [2]Count
	start, stop time.Time
}

// each calls f for every attribute in b.
func each(b []byte, f func(typ uint16, v []byte)) {
	for len(b) >= 4 {
		size := int(binary.NativeEndian.Uint16(b))
		if size < 4 || size > len(b) {
			return
		}
		f(binary.NativeEndian.Uint16(b[2:])&0x3fff, b[4:size])
		b = b[min((size+3)&^3, len(b)):]
	}
}

func be64(b []byte) uint64 {
	if len(b) < 8 {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func be16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func parseTuple(b []byte) (t Tuple) {
	each(b, func(typ uint16, v []byte) {
		switch typ {
		case 1: // addresses
			each(v, func(typ uint16, v []byte) {
				a, _ := netip.AddrFromSlice(v)
				switch typ {
				case 1, 3:
					t.Source = a
				case 2, 4:
					t.Dest = a
				}
			})
		case 2: // protocol
			each(v, func(typ uint16, v []byte) {
				switch {
				case typ == 1 && len(v) > 0:
					t.Protocol = v[0]
				case typ == 2:
					t.SourcePort = be16(v)
				case typ == 3:
					t.DestPort = be16(v)
				}
			})
		}
	})
	return t
}

func parseEntry(b []byte) (entry, bool) {
	var e entry
	count := func(v []byte) (c Count) {
		each(v, func(typ uint16, v []byte) {
			switch typ {
			case 1:
				c.Packets = be64(v)
			case 2:
				c.Bytes = be64(v)
			}
		})
		return c
	}
	each(b, func(typ uint16, v []byte) {
		switch typ {
		case ctaTupleOrig:
			e.orig = parseTuple(v)
		case ctaTupleReply:
			e.reply = parseTuple(v)
		case ctaCountersOrig:
			e.counts[0] = count(v)
		case ctaCountersReply:
			e.counts[1] = count(v)
		case ctaZone:
			e.zone = be16(v)
		case ctaID:
			if len(v) == 4 {
				e.id = binary.BigEndian.Uint32(v)
			}
		case ctaTimestamp:
			each(v, func(typ uint16, v []byte) {
				if n := be64(v); n > 0 && typ == 1 {
					e.start = time.Unix(0, int64(n))
				} else if n > 0 && typ == 2 {
					e.stop = time.Unix(0, int64(n))
				}
			})
		}
	})
	o, r := e.orig, e.reply
	ok := o.Source.IsValid() && o.Dest.IsValid() && r.Source.IsValid() && r.Dest.IsValid() &&
		o.Source.Is4() == o.Dest.Is4() && o.Source.Is4() == r.Source.Is4() && o.Source.Is4() == r.Dest.Is4()
	return e, ok && !o.Source.IsLoopback()
}

// messages calls f for every netlink message in b.
func messages(b []byte, f func(typ uint16, body []byte)) {
	for len(b) >= 16 {
		size := int(binary.NativeEndian.Uint32(b))
		if size < 16 || size > len(b) {
			return
		}
		f(binary.NativeEndian.Uint16(b[4:]), b[16:size])
		b = b[min((size+3)&^3, len(b)):]
	}
}

func openConntrack() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 8<<20)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// dump calls f for every connection there is now.
func dump(ctx context.Context, buf []byte, f func(entry)) error {
	fd, err := openConntrack()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	req := make([]byte, 20)
	binary.NativeEndian.PutUint32(req, 20)
	binary.NativeEndian.PutUint16(req[4:], ctGet)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	for done := false; !done; {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		} else if err != nil {
			return err
		}
		messages(buf[:n], func(typ uint16, body []byte) {
			switch typ {
			case unix.NLMSG_DONE:
				done = true
			case unix.NLMSG_ERROR:
				done = true
				if len(body) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(body)); code != 0 {
						err = unix.Errno(-code)
					}
				}
			case ctNew:
				if len(body) > 4 {
					if e, ok := parseEntry(body[4:]); ok {
						f(e)
					}
				}
			}
		})
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}

type key struct {
	Tuple
	zone uint16
}

// Owner is what the policies decided about a connection.
type Owner struct {
	Policy, In, Out, App, Host, Action, Decryption, Reason string
}

// known is what was reported about a connection before.
type known struct {
	id              uint32
	counts          [2]Count
	began, reported time.Time
	Owner
	round int
}

// tracker turns what the kernel says into flows.
type tracker struct {
	conns map[key]*known
	round int
	owner func(Tuple) Owner
	emit  func(Flow)
}

func since(now, before Count) Count {
	if now.Bytes < before.Bytes || now.Packets < before.Packets {
		return now
	}
	return Count{now.Packets - before.Packets, now.Bytes - before.Bytes}
}

func (t *tracker) see(e entry, now time.Time, ended bool) {
	if e.zone == decrypt.Zone || e.zone == accelerate.Zone {
		return // the inside of a connection that is there already
	}
	k := key{e.orig, e.zone}
	c := t.conns[k]
	if c == nil || c.id != e.id {
		c = &known{id: e.id, began: e.start}
		if c.began.IsZero() {
			c.began = now
		}
		c.reported = c.began
	}
	// The app is often only known after a few packets.
	if (c.App == "" || c.Host == "" || c.Decryption == "") && t.owner != nil {
		o := t.owner(e.orig)
		if o.In == "" && (e.reply.Source != e.orig.Dest || e.reply.SourcePort != e.orig.DestPort) {
			// The policies see where a port forward leads.
			to := e.orig
			to.Dest, to.DestPort = e.reply.Source, e.reply.SourcePort
			o = t.owner(to)
		}
		if o.In != "" {
			c.Owner = o
		}
	}
	c.round = t.round
	f := Flow{
		Tuple: e.orig, Reply: e.reply, Policy: c.Policy, App: c.App, Host: c.Host, Action: c.Action, Decryption: c.Decryption, Reason: c.Reason, In: c.In, Out: c.Out, Began: c.began, Start: c.reported, End: now,
		Delta: [2]Count{since(e.counts[0], c.counts[0]), since(e.counts[1], c.counts[1])}, Total: e.counts, Ended: ended,
	}
	if ended {
		delete(t.conns, k)
	} else {
		t.conns[k] = c
	}
	// The first round only learns what went before we were asked to look.
	if first := t.round == 1 && !ended; !first && (ended && e.counts != [2]Count{} || f.Delta != [2]Count{}) {
		t.emit(f)
	}
	c.counts, c.reported = e.counts, now
}

// forget drops connections that are gone without a word. One that is missing
// for the first time may have an event that was not read yet.
func (t *tracker) forget() {
	for k, c := range t.conns {
		if c.round < t.round-1 {
			delete(t.conns, k)
		}
	}
}

// count makes the kernel count the traffic of connections and remember when
// they began. The function it returns puts the settings back.
func count() (func(), error) {
	const dir = "/proc/sys/net/netfilter/nf_conntrack_"
	old := map[string][]byte{}
	restore := func() {
		for p, b := range old {
			_ = os.WriteFile(p, b, 0o644)
		}
	}
	for _, name := range []string{"acct", "timestamp"} {
		b, err := os.ReadFile(dir + name)
		if err == nil && strings.TrimSpace(string(b)) == "0" {
			if err = os.WriteFile(dir+name, []byte("1"), 0o644); err == nil {
				old[dir+name] = b
			}
		}
		if err != nil && name == "acct" {
			return restore, fmt.Errorf("the kernel does not count traffic: %w", err)
		}
	}
	return restore, nil
}

// counting is held while the kernel counts for us.
var counting sync.Mutex

// followConnections reports each connection when it ends, and those that go on
// at set times, until ctx ends.
func followConnections(ctx context.Context, owner func(Tuple) Owner, emit func(Flow), missed func(error)) {
	// Another one may still be ending, which puts the settings back.
	counting.Lock()
	defer counting.Unlock()
	restore, err := count()
	defer restore()
	if err != nil {
		missed(err)
	}
	for failures := 0; ; failures++ {
		if err := follow(ctx, &tracker{conns: map[key]*known{}, owner: owner, emit: emit}, missed); ctx.Err() != nil {
			return
		} else if err != nil {
			missed(fmt.Errorf("connections cannot be read: %w", err))
		}
		if !pause(ctx, failures) {
			return
		}
	}
}

func follow(ctx context.Context, t *tracker, missed func(error)) error {
	fd, err := openConntrack()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, groupDestroy); err != nil {
		return err
	}
	buf := make([]byte, 1<<18)
	var last time.Time
	for ctx.Err() == nil {
		if time.Since(last) >= reportEvery {
			last = time.Now()
			t.round++
			if err := dump(ctx, buf, func(e entry) { t.see(e, last, false) }); err != nil {
				return err
			}
			t.forget()
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ENOBUFS):
			missed(errors.New("too many connections ended at once, some are missing"))
			continue
		case err != nil:
			return err
		}
		messages(buf[:n], func(typ uint16, body []byte) {
			if typ != ctDelete || len(body) <= 4 {
				return
			}
			if e, ok := parseEntry(body[4:]); ok {
				end := e.stop
				if end.IsZero() {
					end = time.Now()
				}
				t.see(e, end, true)
			}
		})
	}
	return ctx.Err()
}
