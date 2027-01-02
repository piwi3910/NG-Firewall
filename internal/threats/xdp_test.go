package threats

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

func ranges(t testing.TB, l ...string) []ipset.Range {
	var out []ipset.Range
	for _, s := range l {
		r, err := ipset.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return ipset.Merge(out)
}

// frame makes a packet from src. The numbers are the types of the headers
// between Ethernet and IP.
func frame(src string, headers ...uint16) []byte {
	a := netip.MustParseAddr(src)
	ip, typ, ppp := make([]byte, 20), uint16(etherIPv4), uint16(pppIPv4)
	if a.Is6() {
		ip, typ, ppp = make([]byte, 40), etherIPv6, pppIPv6
		copy(ip[ipv6Source:], a.AsSlice())
	} else {
		copy(ip[ipv4Source:], a.AsSlice())
	}
	out := make([]byte, 12)
	for _, h := range headers {
		out = binary.BigEndian.AppendUint16(out, h)
		if h == etherPPPoE {
			out = append(out, 0x11, 0, 0, 1, 0, 0)
			typ = ppp
		} else {
			out = append(out, 0, 7)
		}
	}
	out = binary.BigEndian.AppendUint16(out, typ)
	return append(append(out, ip...), make([]byte, 40)...)
}

func load(t testing.TB, lists [][]ipset.Range, never []ipset.Range) *filter {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	f, err := newFilter(lists, never)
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
	t.Cleanup(f.close)
	return f
}

func TestFilter(t *testing.T) {
	f := load(t, [][]ipset.Range{ranges(t, "198.51.100.0/24", "2001:db8:bad::/48"), ranges(t, "198.51.100.0/24", "203.0.113.5", "10.0.0.0/8")},
		ranges(t, "198.51.100.64/26", "10.0.0.0/8"))
	for _, x := range []struct {
		name  string
		frame []byte
		drop  bool
	}{
		{"listed", frame("198.51.100.1"), true},
		{"in the second list", frame("203.0.113.5"), true},
		{"next to a listed one", frame("203.0.113.6"), false},
		{"an exception", frame("198.51.100.65"), false},
		{"private", frame("10.1.2.3"), false},
		{"IPv6", frame("2001:db8:bad::1"), true},
		{"other IPv6", frame("2001:db8:baa::1"), false},
		{"VLAN", frame("198.51.100.2", etherVLAN), true},
		{"two VLANs", frame("198.51.100.3", etherQinQ, etherVLAN), true},
		{"PPPoE", frame("198.51.100.4", etherPPPoE), true},
		{"PPPoE in a VLAN", frame("198.51.100.5", etherVLAN, etherPPPoE), true},
		{"IPv6 in PPPoE", frame("2001:db8:bad::2", etherPPPoE), true},
		{"harmless in PPPoE", frame("192.0.2.1", etherVLAN, etherPPPoE), false},
		{"no IP", append(make([]byte, 12), 8, 6, 0, 1, 8, 0, 6, 4), false},
		{"cut short", frame("198.51.100.6")[:20], false},
	} {
		for i, want := range []bool{false, x.drop, x.drop} { // the first goes on, to be logged
			got, _, err := f.prog.Test(x.frame)
			if err != nil {
				t.Fatal(err)
			}
			if (got == xdpDrop) != want {
				t.Errorf("%s: packet %d gave %d, want drop %v", x.name, i, got, want)
			}
		}
	}
	n, err := f.counts(2)
	if err != nil || n[0] != 14 || n[1] != 2 {
		t.Errorf("counted %v, %v", n, err)
	}
}

// BenchmarkFilter measures the program alone, with lists of a usual size.
func BenchmarkFilter(b *testing.B) {
	var list []ipset.Range
	for i := range uint32(22_000) {
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], 0x10000000+i*60_013)
		ip := netip.AddrFrom4(a)
		list = append(list, ipset.Range{From: ip, To: ip})
	}
	f := load(b, [][]ipset.Range{ipset.Merge(list)}, ranges(b, "10.0.0.0/8"))
	for name, src := range map[string]string{"listed": "16.0.0.0", "other": "198.51.100.1"} {
		b.Run(name, func(b *testing.B) {
			if _, err := f.prog.Run(&ebpf.RunOptions{Data: frame(src), Repeat: uint32(b.N)}); err != nil {
				b.Fatal(err)
			}
		})
	}
}
