package diag

import (
	"context"
	"net/netip"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/history"
)

func TestMeter(t *testing.T) {
	a := netip.MustParseAddr
	inside := []Inside{{"lan", netip.MustParsePrefix("192.168.1.0/24"), a("192.168.1.1")}}
	out := flow{proto: "tcp", src: a("192.168.1.10"), dst: a("203.0.113.5"), rsrc: a("203.0.113.5"), rdst: a("198.51.100.1"), sport: 5000, dport: 443, sent: 100, received: 1000}
	in := flow{proto: "tcp", src: a("203.0.113.9"), dst: a("198.51.100.1"), rsrc: a("192.168.1.20"), rdst: a("203.0.113.9"), sport: 5001, dport: 22, sent: 10, received: 500}
	own := flow{proto: "udp", src: a("192.168.1.10"), dst: a("192.168.1.1"), rsrc: a("192.168.1.1"), rdst: a("192.168.1.10"), sport: 5002, dport: 53, sent: 5, received: 5}
	now := []flow{out}
	m := &Meter{flows: func(_ context.Context, each func(flow)) error {
		for _, f := range now {
			each(f)
		}
		return nil
	}}
	read := func() history.Usage {
		t.Helper()
		u, err := m.Read(t.Context(), inside, func(_ string, _, _ netip.Addr, _, port int) string {
			if port == 22 {
				return "ssh"
			}
			return ""
		})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if u := read(); len(u.Devices) != 0 {
		t.Errorf("the first reading counted %v", u)
	}
	out.sent, out.received = 150, 3000
	now = []flow{out, in, own}
	u := read()
	for _, x := range []struct {
		in   map[string]history.Traffic
		name string
		want history.Traffic
	}{
		{u.Devices, "192.168.1.10", history.Traffic{Received: 2005, Sent: 55}},
		{u.Devices, "192.168.1.20", history.Traffic{Received: 10, Sent: 500}},
		{u.Destinations, "203.0.113.5", history.Traffic{Received: 2000, Sent: 50}},
		{u.Destinations, "203.0.113.9", history.Traffic{Received: 10, Sent: 500}},
		{u.Apps, "tcp 443", history.Traffic{Received: 2000, Sent: 50}},
		{u.Apps, "ssh", history.Traffic{Received: 10, Sent: 500}},
	} {
		if x.in[x.name] != x.want {
			t.Errorf("%s: got %+v, want %+v", x.name, x.in[x.name], x.want)
		}
	}
	if len(u.Destinations) != 2 || len(u.Apps) != 2 {
		t.Errorf("the firewall itself counts: %v", u)
	}
}
