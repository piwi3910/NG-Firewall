// Package inuse asks the devices on a network which addresses they use. What
// the kernel and the DHCP server know is not enough where another router gives
// out the addresses: a device that never talked to the firewall is not there.
package inuse

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

const (
	rounds = 3
	// wait is how long devices have after each round. Those on Wi-Fi that save
	// power need a part of a second.
	wait = 350 * time.Millisecond
	// keep is how long answers count.
	keep = time.Minute
	// block is the length of the networks that are asked as a whole.
	block = 24
)

// Asker remembers the answers for a while, because forms ask often.
type Asker struct {
	// Ask replaces the network in tests.
	Ask func(ctx context.Context, iface string, addrs []netip.Addr) (map[netip.Addr]string, error)
	now func() time.Time
	mu  sync.Mutex
	got map[key]*answer
}

type key struct {
	iface string
	net   netip.Prefix
}

type answer struct {
	once sync.Once
	at   time.Time
	used map[netip.Addr]string
}

// New returns an Asker for the real network.
func New() *Asker {
	return &Asker{Ask: ask, now: time.Now, got: map[key]*answer{}}
}

// Around returns which addresses next to a are in use on iface, and the hardware
// addresses of the devices that have them. Of a larger network it asks the 256
// addresses around a. Where addresses are public it asks for a alone, as the
// network of a provider is not ours to search.
func (s *Asker) Around(ctx context.Context, iface string, a netip.Addr) map[netip.Addr]string {
	if !a.Is4() || a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() {
		return nil
	}
	bits := 32
	if a.IsPrivate() {
		bits = block
	}
	k := key{iface, netip.PrefixFrom(a, bits).Masked()}
	s.mu.Lock()
	now := s.now()
	for x, v := range s.got {
		if now.Sub(v.at) > keep {
			delete(s.got, x)
		}
	}
	v := s.got[k]
	if v == nil {
		v = &answer{at: now}
		s.got[k] = v
	}
	s.mu.Unlock()
	// Forms that ask for the same at once wait for one answer.
	v.once.Do(func() {
		var all []netip.Addr
		for x := k.net.Addr(); k.net.Contains(x); x = x.Next() {
			all = append(all, x)
		}
		// Another form may wait for it too, so it goes on when this one is closed.
		used, err := s.Ask(context.WithoutCancel(ctx), iface, all)
		if err != nil {
			s.mu.Lock()
			if s.got[k] == v {
				delete(s.got, k)
			}
			s.mu.Unlock()
		}
		v.used = used
	})
	return v.used
}

// Networks asks the first 256 addresses of each network of an interface at once.
func (s *Asker) Networks(ctx context.Context, of map[string][]netip.Prefix) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for iface, nets := range of {
		for _, n := range nets {
			if !n.Addr().Is4() || !n.Addr().IsPrivate() {
				continue
			}
			wg.Go(func() {
				used := s.Around(ctx, iface, n.Masked().Addr())
				mu.Lock()
				defer mu.Unlock()
				for a, mac := range used {
					if n.Contains(a) {
						out[a] = mac
					}
				}
			})
		}
	}
	wg.Wait()
	return out
}

// probe is the question whether anybody uses an address (RFC 5227). It has no
// address of the sender, so that no device learns something wrong from it, and
// routers that answer for other networks leave it alone.
func probe(mac net.HardwareAddr, a netip.Addr) []byte {
	b := []byte{0, 1, 8, 0, 6, 4, 0, 1}
	b = append(append(b, mac...), 0, 0, 0, 0)
	return append(append(b, make([]byte, 6)...), a.AsSlice()...)
}

// user reads from an ARP packet which device says that it has an address. That
// is in answers, and in questions too.
func user(b []byte) (netip.Addr, string, bool) {
	if len(b) < 28 || binary.BigEndian.Uint16(b) != 1 || binary.BigEndian.Uint16(b[2:]) != unix.ETH_P_IP || b[4] != 6 || b[5] != 4 {
		return netip.Addr{}, "", false
	}
	a := netip.AddrFrom4([4]byte(b[14:18]))
	return a, net.HardwareAddr(b[8:14]).String(), !a.IsUnspecified()
}

// ask returns nothing for interfaces without ARP, such as tunnels.
func ask(ctx context.Context, iface string, addrs []netip.Addr) (map[netip.Addr]string, error) {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	if len(i.HardwareAddr) != 6 || i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
		return nil, nil
	}
	own := map[string]bool{}
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, x := range all {
		own[x.HardwareAddr.String()] = true
	}
	proto := binary.NativeEndian.Uint16([]byte{0x08, 0x06})
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: i.Index}); err != nil {
		return nil, err
	}
	to := &unix.SockaddrLinklayer{Protocol: proto, Ifindex: i.Index, Halen: 6, Addr: [8]byte{255, 255, 255, 255, 255, 255}}
	asked := map[netip.Addr]bool{}
	for _, a := range addrs {
		asked[a] = true
	}
	used := map[netip.Addr]string{}
	b := make([]byte, 128)
	// listen reads answers until the time is over or everybody answered.
	listen := func(until time.Time) error {
		for len(used) < len(asked) {
			left := time.Until(until)
			if left <= 0 {
				return nil
			}
			if n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(left.Milliseconds())+1); err != nil && !errors.Is(err, unix.EINTR) {
				return err
			} else if n <= 0 {
				continue
			}
			n, from, err := unix.Recvfrom(fd, b, unix.MSG_DONTWAIT)
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return err
			}
			if at, ok := from.(*unix.SockaddrLinklayer); !ok || at.Pkttype == unix.PACKET_OUTGOING {
				continue
			}
			if a, mac, ok := user(b[:n]); ok && asked[a] && !own[mac] {
				used[a] = mac
			}
		}
		return nil
	}
	for range rounds {
		for n, a := range addrs {
			if used[a] != "" {
				continue
			}
			// A network card whose queue is full drops one. The next round asks again.
			if err := unix.Sendto(fd, probe(i.HardwareAddr, a), 0, to); err != nil && !errors.Is(err, unix.ENOBUFS) {
				return nil, err
			}
			if n%32 == 31 { // not all at once, which Wi-Fi does not take well
				if err := listen(time.Now().Add(5 * time.Millisecond)); err != nil {
					return nil, err
				}
			}
		}
		if err := listen(time.Now().Add(wait)); err != nil {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return withoutProxy(used, len(asked)), nil
}

// withoutProxy leaves out a router that says it has nearly every address.
func withoutProxy(used map[netip.Addr]string, asked int) map[netip.Addr]string {
	count := map[string]int{}
	for _, mac := range used {
		count[mac]++
	}
	for a, mac := range used {
		if count[mac] >= 32 && count[mac] > asked/2 {
			delete(used, a)
		}
	}
	return used
}

// Blocks returns an address of each part of r that Around asks as a whole, at
// most n of them.
func Blocks(r ipset.Range, n int) []netip.Addr {
	var out []netip.Addr
	for a := r.From; a.Is4() && len(out) < n && !r.To.Less(a); {
		out = append(out, a)
		last := ipset.FromPrefix(netip.PrefixFrom(a, block).Masked()).To
		if a = last.Next(); !a.IsValid() {
			break
		}
	}
	return out
}
