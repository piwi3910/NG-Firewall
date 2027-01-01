package ctmark

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReadsMark(t *testing.T) {
	b := make([]byte, headers)
	b = append(b, attribute(3, []byte{1, 2, 3, 4})...)
	b = append(b, attribute(ctMark, []byte{0x12, 0, 0, 1})...)
	b = append(b, attribute(ctLabels, []byte{0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80})...)
	binary.NativeEndian.PutUint32(b, uint32(len(b)))
	if m, err := readMarks(b); err != nil || m.Mark != 0x12000001 || !m.Has(5) || !m.Has(127) || m.Has(4) || m.Has(128) {
		t.Errorf("got %+v, %v", m, err)
	}
	for i := range b {
		_, _ = readMarks(b[:i])
	}
	bad := make([]byte, headers)
	binary.NativeEndian.PutUint16(bad[4:], unix.NLMSG_ERROR)
	missing := -int32(unix.ENOENT)
	binary.NativeEndian.PutUint32(bad[16:], uint32(missing))
	if _, err := readMarks(bad); err != unix.ENOENT {
		t.Errorf("got %v", err)
	}
}

func TestAsksForConnection(t *testing.T) {
	for _, a := range []string{"192.0.2.1:1", "[2001:db8::1]:1"} {
		p := netip.MustParseAddrPort(a)
		if b := ask(ctReply, unix.IPPROTO_TCP, p, p, 3); int(binary.NativeEndian.Uint32(b)) != len(b) || len(b)%4 != 0 {
			t.Errorf("%s: %d bytes: %x", a, len(b), b)
		}
	}
}

func TestChangesMark(t *testing.T) {
	p := netip.MustParseAddrPort("192.0.2.1:1")
	b := Change{Protocol: unix.IPPROTO_TCP, From: p, To: p, Mark: 0x2000, Mask: 0x487000}.message()
	if int(binary.NativeEndian.Uint32(b)) != len(b) || len(b)%4 != 0 {
		t.Errorf("%d bytes: %x", len(b), b)
	}
	// It must never create a connection.
	if f := binary.NativeEndian.Uint16(b[6:]); f&unix.NLM_F_CREATE != 0 {
		t.Errorf("flags %#x", f)
	}
	if m, err := readMarks(b); err != nil || m.Mark != 0x2000 {
		t.Errorf("got %+v, %v", m, err)
	}
}
