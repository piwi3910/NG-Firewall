package behaviour

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// question reads who asks for which address from an ARP packet.
func question(b []byte) (mac string, from, to netip.Addr, ok bool) {
	const ethernet, request = 1, 1
	if len(b) < 28 || binary.BigEndian.Uint16(b) != ethernet || binary.BigEndian.Uint16(b[2:]) != unix.ETH_P_IP || b[4] != 6 || b[5] != 4 || binary.BigEndian.Uint16(b[6:]) != request {
		return "", from, to, false
	}
	from, to = netip.AddrFrom4([4]byte(b[14:18])), netip.AddrFrom4([4]byte(b[24:28]))
	// A device that asks for its own address looks whether it is free.
	return net.HardwareAddr(b[8:14]).String(), from, to, from != to && !from.IsUnspecified()
}

// Run listens to who asks for the addresses of others. A device that scans its
// own network asks for each of them, which is all that the firewall sees of it.
func (m *Manager) Run(ctx context.Context) {
	for ctx.Err() == nil {
		again := time.Second // so that it begins soon after somebody switches it on
		if m.listens() {
			if err := m.listen(ctx); err != nil {
				slog.Warn("scans within one network are not noticed", "error", err)
				again = 10 * time.Second
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(again):
		}
	}
}

func (m *Manager) listens() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.on && m.checks(api.BehaviourChecksScan)
}

func (m *Manager) listen(ctx context.Context) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(binary.NativeEndian.Uint16([]byte{0x08, 0x06})))
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	b := make([]byte, 128)
	for ctx.Err() == nil && m.listens() {
		n, from, err := unix.Recvfrom(fd, b, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENETDOWN) {
			continue
		}
		if err != nil {
			return err
		}
		at, ok := from.(*unix.SockaddrLinklayer)
		if !ok || at.Pkttype == unix.PACKET_OUTGOING || at.Halen != 6 {
			continue
		}
		mac, sender, asked, ok := question(b[:n])
		if !ok || mac != net.HardwareAddr(at.Addr[:6]).String() {
			continue
		}
		if dev, err := net.InterfaceByIndex(at.Ifindex); err == nil {
			m.asked(dev.Name, mac, sender, asked)
		}
	}
	return nil
}

func (m *Manager) asked(iface, mac string, sender, asked netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on || !slices.Contains(m.inside, iface) {
		return
	}
	now := m.now()
	if p := m.profile(mac, "", sender, now); p != nil {
		m.contact(mac, p, Flow{At: now, Peer: asked})
	}
}
