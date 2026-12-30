package mld

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func report(kind byte, group string, from ...string) []byte {
	b := make([]byte, 28)
	b[0], b[7], b[8] = report2, 1, kind
	binary.BigEndian.PutUint16(b[10:], uint16(len(from)))
	g := netip.MustParseAddr(group).As16()
	copy(b[12:], g[:])
	for _, s := range from {
		a := netip.MustParseAddr(s).As16()
		b = append(b, a[:]...)
	}
	return b
}

func TestReceivers(t *testing.T) {
	x, now := table{}, time.Now()
	g, a, b := netip.MustParseAddr("ff3e::1"), netip.MustParseAddr("2001:db8::a"), netip.MustParseAddr("2001:db8::b")
	x.take(1, report(5, "ff3e::1", "2001:db8::a"), now)
	x.take(2, report(4, "ff3e::1"), now)
	x.take(1, report(4, "ff02::fb"), now)
	if got := fmt.Sprint(x.to(g, a), x.to(g, b), len(x.all())); got != "[1 2] [2] 1" {
		t.Error(got)
	}
	// One leaves. The others are asked and have a moment to answer.
	if left := x.take(2, report(3, "ff3e::1"), now); len(left) != 1 || left[0] != g {
		t.Error(left)
	}
	x.expire(now.Add(time.Second))
	if len(x.to(g, b)) != 1 {
		t.Error("gone at once")
	}
	x.expire(now.Add(last + time.Second))
	if got := fmt.Sprint(x.to(g, a), x.to(g, b)); got != "[1] []" || x.all()[0].source != a {
		t.Error(got)
	}
	x.expire(now.Add(forget + time.Second))
	if len(x.all()) != 0 {
		t.Error("a receiver that is silent still counts")
	}
}

func TestBrokenMessages(t *testing.T) {
	x := table{}
	full := report(5, "ff3e::1", "2001:db8::a", "2001:db8::b")
	for n := range full {
		x.take(1, full[:n], time.Now())
	}
	if len(x.all()) != 0 {
		t.Error(x.all())
	}
}
