package cluster

import (
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/ipv6"
)

const (
	protoARP   = 0x0806
	arpRequest = 1
	arpReply   = 2
)

// announce tells the neighbours of each address that it is on this machine
// now, so that they and the switches do not go on sending to the other one.
func announce(as []address) {
	for _, a := range as {
		i, err := net.InterfaceByName(a.Dev)
		if err != nil || len(i.HardwareAddr) != 6 {
			continue
		}
		p, err := netip.ParsePrefix(a.Address)
		if err != nil {
			continue
		}
		if p.Addr().Is4() {
			err = announce4(i, p.Addr())
		} else {
			err = announce6(i, p.Addr())
		}
		if err != nil {
			slog.Debug("cannot announce an address", "address", a.Address, "interface", a.Dev, "error", err)
		}
	}
}

func arp(kind uint16, mac net.HardwareAddr, ip netip.Addr) []byte {
	b := binary.BigEndian.AppendUint16(nil, 1) // Ethernet
	b = binary.BigEndian.AppendUint16(b, 0x0800)
	b = append(b, 6, 4)
	b = binary.BigEndian.AppendUint16(b, kind)
	b = append(append(b, mac...), ip.AsSlice()...)
	target := make([]byte, 6)
	if kind == arpReply {
		target = mac
	}
	return append(append(b, target...), ip.AsSlice()...)
}

func announce4(i *net.Interface, ip netip.Addr) error {
	proto := protoARP<<8&0xff00 | protoARP>>8 // in network order
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	to := &syscall.SockaddrLinklayer{Protocol: uint16(proto), Ifindex: i.Index, Halen: 6, Addr: [8]byte{255, 255, 255, 255, 255, 255}}
	// Some devices only listen to one of the two.
	for _, kind := range []uint16{arpRequest, arpReply} {
		if err := syscall.Sendto(fd, arp(kind, i.HardwareAddr, ip), 0, to); err != nil {
			return err
		}
	}
	return nil
}

func announce6(i *net.Interface, ip netip.Addr) error {
	c, err := net.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return err
	}
	defer c.Close()
	p := ipv6.NewPacketConn(c)
	if err := p.SetMulticastHopLimit(255); err != nil {
		return err
	}
	// Neighbour advertisement from a router that replaces what was known. The
	// kernel fills in the checksum.
	b := append([]byte{136, 0, 0, 0, 0xa0, 0, 0, 0}, ip.AsSlice()...)
	b = append(append(b, 2, 1), i.HardwareAddr...)
	_, err = p.WriteTo(b, &ipv6.ControlMessage{IfIndex: i.Index, Src: ip.AsSlice()}, &net.IPAddr{IP: net.IPv6linklocalallnodes})
	return err
}
