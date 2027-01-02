package discover

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
)

// habit is how a device asks a DHCP server for an address. Each operating
// system asks for other things in another order, so this tells them apart.
type habit struct {
	Options  []byte `json:"options,omitempty"` // that it asks for, in its order
	Vendor   string `json:"vendor,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

func (p habit) equal(o habit) bool {
	return bytes.Equal(p.Options, o.Options) && p.Vendor == o.Vendor && p.Hostname == o.Hostname
}

func (p habit) asks(options ...byte) bool {
	return !slices.ContainsFunc(options, func(o byte) bool { return !bytes.Contains(p.Options, []byte{o}) })
}

func (p habit) system() api.DeviceSystem {
	vendor := strings.ToLower(p.Vendor)
	begins := func(options ...byte) bool { return bytes.HasPrefix(p.Options, options) }
	switch {
	case strings.HasPrefix(vendor, "android-dhcp"):
		return api.DeviceSystemAndroid
	case strings.HasPrefix(vendor, "msft"):
		return api.DeviceSystemWindows
	case strings.HasPrefix(vendor, "dhcpcd") && strings.Contains(vendor, "linux"):
		return api.DeviceSystemLinux
	case vendor != "":
		return "" // something that says what it is, and it is none of these
	case p.asks(43, 44, 46, 47, 249):
		return api.DeviceSystemWindows
	case (begins(1, 121, 3, 6, 15) || begins(1, 3, 6, 15, 119)) && p.asks(119, 252):
		if p.asks(95, 44, 46) {
			return api.DeviceSystemMacos
		}
		return api.DeviceSystemIos
	case begins(1, 3, 6, 15, 26, 28, 51, 58, 59), begins(1, 33, 3, 6, 15, 26, 28, 51, 58, 59):
		return api.DeviceSystemAndroid
	case begins(1, 28, 2, 3, 15, 6), begins(1, 2, 6, 12, 15, 26, 28, 121):
		return api.DeviceSystemLinux
	}
	return ""
}

// parse reads a request of a DHCP client from an IPv4 packet.
func parse(b []byte) (mac string, p habit, ok bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return "", p, false
	}
	head := int(b[0]&15) * 4
	if b[9] != unix.IPPROTO_UDP || head < 20 || len(b) < head+8+240 || binary.BigEndian.Uint16(b[head+2:]) != 67 {
		return "", p, false
	}
	b = b[head+8:]
	// A request over Ethernet that no other router passed on.
	if b[0] != 1 || b[1] != 1 || b[2] != 6 || !bytes.Equal(b[24:28], make([]byte, 4)) || !bytes.Equal(b[236:240], []byte{99, 130, 83, 99}) {
		return "", p, false
	}
	mac = net.HardwareAddr(b[28:34]).String()
	kind := byte(0)
	for o := b[240:]; len(o) > 1 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		n := int(o[1])
		if len(o) < 2+n {
			break
		}
		v := o[2 : 2+n]
		switch o[0] {
		case 53:
			if n == 1 {
				kind = v[0]
			}
		case 55:
			p.Options = bytes.Clone(v)
		case 60:
			p.Vendor = clean(string(v))
		case 12:
			p.Hostname = clean(string(v))
		}
		o = o[2+n:]
	}
	const discover, request = 1, 3
	return mac, p, (kind == discover || kind == request) && len(p.Options) > 0
}

// requests lets only packets to a DHCP server pass, so the kernel wakes nobody
// for the other traffic.
var requests = []bpf.Instruction{
	bpf.LoadAbsolute{Off: 9, Size: 1},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP, SkipTrue: 6},
	bpf.LoadAbsolute{Off: 6, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff, SkipTrue: 4}, // a later fragment
	bpf.LoadMemShift{Off: 0},
	bpf.LoadIndirect{Off: 2, Size: 2},
	bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 67, SkipTrue: 1},
	bpf.RetConstant{Val: 2048},
	bpf.RetConstant{Val: 0},
}

// listen notices how devices ask for an address, whichever DHCP server they
// use. It only listens.
func (m *Manager) listen(ctx context.Context) {
	fd, err := open()
	if err != nil {
		slog.Warn("devices cannot be recognised by how they ask for an address", "error", err)
		return
	}
	defer unix.Close(fd)
	b := make([]byte, 2048)
	for ctx.Err() == nil {
		n, from, err := unix.Recvfrom(fd, b, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			// Such as an interface that went down. Others still work.
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		at, ok := from.(*unix.SockaddrLinklayer)
		if !ok || at.Pkttype == unix.PACKET_OUTGOING || at.Halen != 6 {
			continue
		}
		mac, p, ok := parse(b[:n])
		if !ok || mac != net.HardwareAddr(at.Addr[:6]).String() {
			continue
		}
		if dev, err := net.InterfaceByIndex(at.Ifindex); err == nil {
			m.heard(dev.Name, mac, p)
		}
	}
}

func open() (int, error) {
	filter, err := bpf.Assemble(requests)
	if err != nil {
		return 0, err
	}
	// Without a protocol it gets nothing until the filter is in place.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	raw := make([]unix.SockFilter, len(filter))
	for i, f := range filter {
		raw[i] = unix.SockFilter{Code: f.Op, Jt: f.Jt, Jf: f.Jf, K: f.K}
	}
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(raw)), Filter: &raw[0]})
	if err == nil {
		// So it notices the end of the program.
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1})
	}
	if err == nil {
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16([]byte{0x08, 0x00})})
	}
	if err != nil {
		unix.Close(fd)
		return 0, err
	}
	return fd, nil
}

// heard remembers how a device asked. The device itself is found when it talks
// to the firewall, a moment later.
func (m *Manager) heard(iface, mac string, p habit) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.ContainsFunc(m.inside, func(i diag.Inside) bool { return i.Interface == iface }) {
		return
	}
	if r := m.devices[mac]; r != nil {
		if !r.Habit.equal(p) {
			r.Habit, m.changed = p, true
		}
		return
	}
	if len(m.habits) >= most {
		clear(m.habits)
	}
	m.habits[mac] = p
}
