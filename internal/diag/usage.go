package diag

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/azrtydxb/Kuvryn-Guard/internal/history"
)

// Meter counts who used the line between two readings of the connection table.
type Meter struct {
	flows  func(context.Context, func(flow)) error
	before map[string]count
}

// NewMeter creates a meter. Its first reading only looks where the counters are.
func NewMeter() *Meter { return &Meter{flows: flows} }

// Read returns the traffic since the last reading. app names the app of a
// connection, or returns an empty string.
func (m *Meter) Read(ctx context.Context, inside []Inside, app func(protocol string, source, destination netip.Addr, sourcePort, port int) string) (history.Usage, error) {
	after := map[string]count{}
	u := history.Usage{Devices: map[string]history.Traffic{}, Apps: map[string]history.Traffic{}, Destinations: map[string]history.Traffic{}}
	within := func(a netip.Addr) (is, own bool) {
		for _, i := range inside {
			own = own || a == i.Own
			is = is || i.Network.Contains(a)
		}
		return is && !own, own
	}
	add := func(to map[string]history.Traffic, k string, sent, received int64) {
		t := to[k]
		to[k] = history.Traffic{Received: t.Received + received, Sent: t.Sent + sent}
	}
	err := m.flows(ctx, func(f flow) {
		k := f.key()
		after[k] = count{f.sent, f.received}
		old := m.before[k]
		sent, received := f.sent-old.sent, f.received-old.received
		if sent < 0 || received < 0 {
			sent, received = f.sent, f.received // another connection with the same ports
		}
		if m.before == nil || sent+received == 0 {
			return
		}
		from, _ := within(f.src)
		to, _ := within(f.rsrc)
		if from {
			add(u.Devices, f.src.String(), sent, received)
		}
		if to && f.rsrc != f.src {
			add(u.Devices, f.rsrc.String(), received, sent)
		}
		if !from {
			sent, received = received, sent
		}
		switch {
		case from && !to:
			if _, own := within(f.dst); own {
				return // a question to the firewall itself
			}
			add(u.Destinations, f.dst.String(), sent, received)
		case to && !from:
			add(u.Destinations, f.src.String(), sent, received)
		case !from:
			return
		}
		name := app(f.proto, f.src, f.dst, f.sport, f.dport)
		if name == "" {
			if name = f.proto; f.dport != 0 {
				name = fmt.Sprintf("%s %d", f.proto, f.dport)
			}
		}
		add(u.Apps, name, sent, received)
	})
	if err != nil {
		return history.Usage{}, err // counted next time
	}
	m.before = after
	return u, nil
}
