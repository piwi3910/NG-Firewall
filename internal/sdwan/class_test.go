package sdwan

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
)

// packet is an Ethernet frame with UDP from port, which has this traffic class.
func packet(v6 bool, class byte, port uint16) []byte {
	eth := append(make([]byte, 12), 0x08, 0x00)
	ip := make([]byte, 20)
	ip[0], ip[1], ip[3], ip[8], ip[9], ip[12], ip[16] = 0x45, class, 100, 64, 17, 10, 10
	binary.BigEndian.PutUint16(ip[10:], ^sum(ip))
	if v6 {
		eth[12], eth[13] = 0x86, 0xdd
		ip = make([]byte, 40)
		ip[0], ip[1], ip[2], ip[6], ip[7] = 0x60|class>>4, class<<4|0x5, 0x77, 17, 64
	}
	udp := make([]byte, 80)
	binary.BigEndian.PutUint16(udp, port)
	return append(append(eth, ip...), udp...)
}

func sum(b []byte) uint16 {
	var s uint32
	for i := 0; i < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

// WireGuard is between the two programs. Here they look at the same packet.
func TestClassGoesOutside(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	p, err := classProgram(append(append(asm.Instructions{asm.Mov.Reg(asm.R9, asm.R1)}, append(remember(etherSize), asm.Mov.Reg(asm.R1, asm.R9))...), append(reveal(etherSize, 51900, 80), asm.Return())...))
	var v *ebpf.VerifierError
	if errors.As(err, &v) {
		t.Fatalf("%+v", v)
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, ebpf.ErrNotSupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, x := range []struct {
		name     string
		priority uint32
		dscp     byte
		port     uint16
		want     byte
	}{
		{"mark in the packet", 0, 46, 51900, 46},
		{"no mark", 0, 0, 51979, 0},
		{"priority of other kinds", 6, 10, 51900, 10},
		{"low", 0x10001, 46, 51900, 8},
		{"normal", 0x10002, 46, 51900, 0},
		{"high", 0x10003, 0, 51900, 34},
		{"highest", 0x10004, 1, 51900, 46},
		{"accelerated", 0, accelerate.Tag, 51900, 0},
		{"another port", 0x10004, 1, 51980, 1},
		{"port below", 0x10004, 1, 51899, 1},
	} {
		for _, v6 := range []bool{false, true} {
			const ecn = 2
			in := packet(v6, x.dscp<<2|ecn, x.port)
			// The context of the kernel has more fields than this at its end.
			ctx := make([]byte, 192)
			binary.NativeEndian.PutUint32(ctx[skbPriority:], x.priority)
			out := make([]byte, len(in)+64)
			run := ebpf.RunOptions{Data: in, DataOut: out, Context: ctx}
			if _, err := p.Run(&run); err != nil {
				t.Fatal(err)
			}
			want := packet(v6, x.want<<2|ecn, x.port)
			if got := run.DataOut; string(got) != string(want) {
				t.Errorf("%s, IPv6 %v:\n%s should be\n%s", x.name, v6, hex.EncodeToString(got[:60]), hex.EncodeToString(want[:60]))
			}
		}
	}
}
