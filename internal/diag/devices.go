package diag

import (
	"cmp"
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	sampleEvery = 2 * time.Second
	sampleIdle  = 30 * time.Second
)

// Inside is a network with devices, and the interface it is on.
type Inside struct {
	Interface string
	Network   netip.Prefix
	Own       netip.Addr
}

// holds reports whether a can be a device of the network. What goes to everybody
// in an IPv4 network has the last address, which is no device.
func (i Inside) holds(a netip.Addr) bool {
	if !i.Network.Contains(a) {
		return false
	}
	return !a.Is4() || i.Network.Bits() > 30 || i.Network.Contains(a.Next())
}

type usage struct {
	iface       string
	connections int
	receive     int64 // bits per second
	send        int64
}

// Stream is a connection that carries something now.
type Stream struct {
	Protocol         string
	Source, Dest     netip.Addr // as the sender wrote them
	Target           netip.Addr // who answers
	SrcPort, DstPort int
	Sent, Received   int64 // bits per second, seen from the source
	SentBytes        int64 // since it began
	ReceivedBytes    int64
}

// Devices measures the traffic of inside devices while somebody looks.
type Devices struct {
	flows func(context.Context, func(flow)) error

	mu      sync.Mutex
	wanted  time.Time
	running bool
	inside  []Inside
	now     map[netip.Addr]usage
	streams []Stream
}

// NewDevices creates a meter that is idle until it is read.
func NewDevices() *Devices { return &Devices{flows: flows} }

// Streams returns the connections of a device that carry something now. It
// keeps measuring for a while, like Read.
func (d *Devices) Streams(inside []Inside, of func(netip.Addr) bool) []Stream {
	d.want(inside)
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []Stream
	for _, s := range d.streams {
		if of(s.Source) || of(s.Target) {
			out = append(out, s)
		}
	}
	return out
}

func (d *Devices) want(inside []Inside) {
	d.mu.Lock()
	d.wanted, d.inside = time.Now(), inside
	start := !d.running
	d.running = true
	d.mu.Unlock()
	if start {
		first := make(chan struct{})
		go d.run(first)
		<-first
	}
}

// Read returns the last measurement and keeps measuring for a while.
func (d *Devices) Read(inside []Inside) []api.DeviceTraffic {
	d.want(inside)
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []api.DeviceTraffic{}
	for a, u := range d.now {
		out = append(out, api.DeviceTraffic{Address: a.String(), Interface: u.iface, Connections: u.connections, ReceiveBitsPerSecond: u.receive, SendBitsPerSecond: u.send})
	}
	slices.SortFunc(out, func(a, b api.DeviceTraffic) int {
		return cmp.Or(cmp.Compare(b.ReceiveBitsPerSecond+b.SendBitsPerSecond, a.ReceiveBitsPerSecond+a.SendBitsPerSecond),
			netip.MustParseAddr(a.Address).Compare(netip.MustParseAddr(b.Address)))
	})
	return out
}

type count struct{ sent, received int64 }

func (d *Devices) run(first chan struct{}) {
	var before map[string]count
	var last time.Time
	for {
		d.mu.Lock()
		inside := d.inside
		if before != nil && time.Since(d.wanted) > sampleIdle {
			d.running, d.now, d.streams = false, nil, nil
			d.mu.Unlock()
			return
		}
		d.mu.Unlock()
		start := time.Now()
		after, now, streams, err := d.measure(inside, before, start.Sub(last))
		if err != nil {
			slog.Warn("cannot measure devices", "error", err)
		}
		d.mu.Lock()
		d.now, d.streams = now, streams
		d.mu.Unlock()
		if before == nil {
			close(first)
		}
		before, last = after, start
		// A busy firewall has a long table. Reading it must not take over.
		time.Sleep(max(sampleEvery, 10*time.Since(start)))
	}
}

func (d *Devices) measure(inside []Inside, before map[string]count, passed time.Duration) (map[string]count, map[netip.Addr]usage, []Stream, error) {
	var streams []Stream
	after, now := map[string]count{}, map[netip.Addr]usage{}
	where := func(a netip.Addr) (string, bool) {
		iface := ""
		for _, i := range inside {
			if a == i.Own {
				return "", false
			}
			if i.holds(a) {
				iface = i.Interface
			}
		}
		return iface, iface != ""
	}
	err := d.flows(context.Background(), func(f flow) {
		k := f.key()
		after[k] = count{f.sent, f.received}
		sent, received := f.sent, f.received
		if old, ok := before[k]; ok {
			sent, received = sent-old.sent, received-old.received
		}
		if before == nil || sent < 0 || received < 0 {
			sent, received = 0, 0 // the first look, or counted anew
		}
		add := func(a netip.Addr, up, down int64) {
			iface, ok := where(a)
			if !ok {
				return
			}
			u := now[a]
			u.iface = iface
			u.connections++
			if passed > 0 {
				u.send += int64(float64(up*8) / passed.Seconds())
				u.receive += int64(float64(down*8) / passed.Seconds())
			}
			now[a] = u
		}
		add(f.src, sent, received)
		if f.rsrc != f.src {
			add(f.rsrc, received, sent)
		}
		if sent+received > 0 && passed > 0 {
			speed := func(n int64) int64 { return int64(float64(n*8) / passed.Seconds()) }
			streams = append(streams, Stream{f.proto, f.src, f.dst, f.rsrc, f.sport, f.dport, speed(sent), speed(received), f.sent, f.received})
		}
	})
	return after, now, streams, err
}
