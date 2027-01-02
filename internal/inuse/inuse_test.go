package inuse

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ipset"
)

func TestPackets(t *testing.T) {
	a := netip.MustParseAddr("192.168.10.214")
	b := probe([]byte{2, 0, 0, 0, 0, 1}, a)
	if want := []byte{0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 168, 10, 214}; !bytes.Equal(b, want) {
		t.Errorf("% x", b)
	}
	if _, _, ok := user(b); ok {
		t.Error("a question without a sender counts as a user")
	}
	reply := []byte{0, 1, 8, 0, 6, 4, 0, 2, 0xcc, 0x7b, 0, 0, 0, 9, 192, 168, 10, 214, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	if x, mac, ok := user(reply); !ok || x != a || mac != "cc:7b:00:00:00:09" {
		t.Error(x, mac, ok)
	}
	if _, _, ok := user(reply[:20]); ok {
		t.Error("half a packet")
	}
}

func TestAround(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	now, broken := time.Unix(0, 0), false
	s := New()
	s.now = func() time.Time { return now }
	s.Ask = func(_ context.Context, iface string, l []netip.Addr) (map[netip.Addr]string, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, fmt.Sprint(iface, " ", l[0], " ", len(l)))
		if broken {
			return nil, errors.New("down")
		}
		return map[netip.Addr]string{l[len(l)-1]: "cc:7b:00:00:00:09"}, nil
	}
	check := func(a, want string) {
		t.Helper()
		asked = nil
		s.Around(context.Background(), "eth1", netip.MustParseAddr(a))
		if got := fmt.Sprint(asked); got != want {
			t.Errorf("%s: %s, want %s", a, got, want)
		}
	}
	check("192.168.10.214", "[eth1 192.168.10.0 256]")
	check("192.168.10.9", "[]") // known
	check("198.51.100.7", "[eth1 198.51.100.7 1]")
	check("fd00::1", "[]")
	now = now.Add(keep + time.Second)
	broken = true
	check("192.168.10.9", "[eth1 192.168.10.0 256]")
	check("192.168.10.9", "[eth1 192.168.10.0 256]") // no answer is not kept
	broken = false
	got := s.Networks(context.Background(), map[string][]netip.Prefix{"eth1": {netip.MustParsePrefix("192.168.10.1/25"), netip.MustParsePrefix("198.51.100.1/24")}, "eth2": {netip.MustParsePrefix("10.0.0.1/8")}})
	if len(got) != 1 || got[netip.MustParseAddr("10.0.0.255")] == "" {
		t.Error(got)
	}
}

func TestProxy(t *testing.T) {
	used := map[netip.Addr]string{}
	a := netip.MustParseAddr("10.0.0.0")
	for n := range 200 {
		used[a] = "router"
		if n == 5 {
			used[a] = "device"
		}
		a = a.Next()
	}
	if got := withoutProxy(used, 256); len(got) != 1 {
		t.Error(len(got))
	}
}

func TestBlocks(t *testing.T) {
	r, _ := ipset.Parse("10.0.0.200-10.0.3.5")
	if got := fmt.Sprint(Blocks(r, 9)); got != "[10.0.0.200 10.0.1.0 10.0.2.0 10.0.3.0]" {
		t.Error(got)
	}
}
