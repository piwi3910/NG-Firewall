package sdwan

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// exit is how packets leave: through one interface, with a mark that chooses
// the routing table.
type exit struct {
	iface string
	mark  uint32
	v6    bool
}

type answer struct {
	token uint64
	seq   uint32
	at    time.Time
}

// pinger sends echo requests and hands out the answers.
type pinger struct {
	id      int
	answers chan answer

	mu      sync.Mutex
	sockets map[exit]net.PacketConn
}

func newPinger() *pinger {
	return &pinger{id: os.Getpid() & 0xffff, answers: make(chan answer, 1024), sockets: map[exit]net.PacketConn{}}
}

func (p *pinger) open(e exit) (net.PacketConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.sockets[e]; c != nil {
		return c, nil
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = unix.BindToDevice(int(fd), e.iface)
			if err == nil {
				err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(e.mark))
			}
			// Only the answers, not every ICMP packet of the interface.
			if err == nil && e.v6 {
				f := unix.ICMPv6Filter{}
				for i := range f.Data {
					f.Data[i] = ^uint32(0)
				}
				f.Data[ipv6.ICMPTypeEchoReply>>5] &^= 1 << (uint(ipv6.ICMPTypeEchoReply) & 31)
				err = unix.SetsockoptICMPv6Filter(int(fd), unix.IPPROTO_ICMPV6, unix.ICMPV6_FILTER, &f)
			} else if err == nil {
				const icmpFilter = 1
				err = unix.SetsockoptInt(int(fd), unix.SOL_RAW, icmpFilter, ^(1 << uint(ipv4.ICMPTypeEchoReply)))
			}
		}); cerr != nil {
			return cerr
		}
		return err
	}}
	network := "ip4:icmp"
	if e.v6 {
		network = "ip6:ipv6-icmp"
	}
	c, err := lc.ListenPacket(context.Background(), network, "")
	if err != nil {
		return nil, err
	}
	p.sockets[e] = c
	go p.read(c, e.v6)
	return c, nil
}

func (p *pinger) read(c net.PacketConn, v6 bool) {
	b := make([]byte, 1500)
	proto := 1
	if v6 {
		proto = 58
	}
	for {
		n, _, err := c.ReadFrom(b)
		if err != nil {
			return // closed
		}
		at := time.Now()
		m, err := icmp.ParseMessage(proto, b[:n])
		if err != nil {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); ok && e.ID == p.id && len(e.Data) >= 12 {
			select {
			case p.answers <- answer{binary.BigEndian.Uint64(e.Data), binary.BigEndian.Uint32(e.Data[8:]), at}:
			default:
			}
		}
	}
}

// send asks to for an answer that carries token and seq. The token is secret,
// so that nobody else can answer.
func (p *pinger) send(e exit, to netip.Addr, token uint64, seq uint32) error {
	c, err := p.open(e)
	if err != nil {
		return err
	}
	data := make([]byte, 56)
	binary.BigEndian.PutUint64(data, token)
	binary.BigEndian.PutUint32(data[8:], seq)
	m := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: p.id, Seq: int(seq & 0xffff), Data: data}}
	if e.v6 {
		m.Type = ipv6.ICMPTypeEchoRequest
	}
	b, err := m.Marshal(nil) // the kernel adds the checksum for IPv6
	if err != nil {
		return err
	}
	if _, err := c.WriteTo(b, &net.IPAddr{IP: to.AsSlice()}); err != nil {
		p.forget(e) // the interface may have come back as another one
		return fmt.Errorf("sending through %s: %w", e.iface, err)
	}
	return nil
}

func (p *pinger) forget(e exit) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.sockets[e]; c != nil {
		_ = c.Close()
		delete(p.sockets, e)
	}
}

// keep closes the sockets that are not in use any more.
func (p *pinger) keep(used map[exit]bool) {
	p.mu.Lock()
	var gone []exit
	for e := range p.sockets {
		if !used[e] {
			gone = append(gone, e)
		}
	}
	p.mu.Unlock()
	for _, e := range gone {
		p.forget(e)
	}
}
