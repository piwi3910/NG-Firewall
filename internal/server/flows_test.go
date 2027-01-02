package server

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/traffic"
)

func TestJoinFlows(t *testing.T) {
	a := netip.MustParseAddr
	tv, nas, web, web2 := a("192.168.1.20"), a("192.168.1.10"), a("203.0.113.80"), a("203.0.113.81")
	l := joinFlows([]diag.Stream{
		{Protocol: "tcp", Source: tv, Dest: web, Target: web, SrcPort: 1, DstPort: 443, Sent: 10, Received: 1000, SentBytes: 1, ReceivedBytes: 100},
		{Protocol: "tcp", Source: tv, Dest: web2, Target: web2, SrcPort: 2, DstPort: 443, Sent: 10, Received: 3000, SentBytes: 1, ReceivedBytes: 300},
		{Protocol: "tcp", Source: web, Dest: a("198.51.100.1"), Target: nas, SrcPort: 3, DstPort: 443, Sent: 5, Received: 700}, // a port forward
		{Protocol: "tcp", Source: tv, Dest: nas, Target: nas, SrcPort: 4, DstPort: 445, Sent: 90000, Received: 2},
		{Protocol: "udp", Source: a("127.0.0.1"), Dest: a("127.0.0.1"), Target: a("127.0.0.1"), Sent: 1e9},
	}, func(x diag.Stream) (parties, traffic.Ownership) {
		switch {
		case x.Source == tv && x.Target == nas:
			return parties{direction: among, device: "tv", name: "tv", peer: nas}, traffic.Ownership{In: "lan", Out: "lan"}
		case x.Source == tv:
			return parties{direction: outward, device: "tv", name: "tv", peer: x.Target, site: "video.example", host: x.Target.String() + ".video.example", country: "NL"}, traffic.Ownership{App: "video", Policy: "web", In: "lan", Out: "wan"}
		case x.Target == nas:
			return parties{direction: inward, device: "nas", peer: web, backwards: true}, traffic.Ownership{In: "wan", Out: "lan"}
		}
		return parties{direction: firewall}, traffic.Ownership{}
	}, map[string]string{"lan": "inside", "wan": "outside"}, func(string) (string, string) { return "", "" })
	for text, want := range map[string]int{"": 3, "app:video": 1, "device:tv": 2, "destination:video.example": 1, `app:"tcp 445"`: 1, "country:none": 2, "receive:>1000": 1, "192.168.1.10": 2, "to:inside or policy:web": 2, "-device:tv": 1} {
		c := l
		c.Flows = slices.Clone(l.Flows)
		if got := pickFlows(c, text, "", 5); got.Total != want || got.Devices != 2 || got.Connections != 4 || len(*got.Top) != len(countedFlows) {
			t.Errorf("%q: %+v", text, got)
		}
	}
	if got := pickFlows(api.FlowList{Flows: slices.Clone(l.Flows)}, "", "receive", 0).Flows; got[0].ReceiveBitsPerSecond != 2 {
		t.Errorf("%+v", got)
	}
	l = pickFlows(l, "", "", 0)
	if l.Total != 3 || l.ReceiveBitsPerSecond != 4005 || l.SendBitsPerSecond != 720 {
		t.Fatalf("%+v", l)
	}
	if f := l.Flows[0]; f.Peer != "192.168.1.10" || f.SendBitsPerSecond != 90000 || model.Str(f.To) != "inside" {
		t.Errorf("%+v", f)
	}
	if f := l.Flows[1]; f.Connections != 2 || f.ReceiveBitsPerSecond != 4000 || f.ReceivedBytes != 400 || *f.Host != "203.0.113.81.video.example" || *f.App != "video" || *f.From != "inside" || *f.To != "outside" {
		t.Errorf("%+v", f)
	}
	if f := l.Flows[2]; f.Device != "192.168.1.10" || f.SendBitsPerSecond != 700 || f.ReceiveBitsPerSecond != 5 || *f.From != "inside" || *f.To != "outside" {
		t.Errorf("%+v", f)
	}
}
