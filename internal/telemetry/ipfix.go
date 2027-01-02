package telemetry

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	template4 = 256
	template6 = 257
	// maxPacket fits every line, also one with PPPoE and a tunnel.
	maxPacket      = 1280
	templatesEvery = time.Minute
	flushEvery     = time.Second
	endOfFlow      = 3
	activeTimeout  = 2
)

// Numbers and lengths of information elements, see
// https://www.iana.org/assignments/ipfix.
var (
	common = [][2]uint16{
		{7, 2}, {11, 2}, // ports
		{4, 1},           // protocol
		{10, 4}, {14, 4}, // interfaces
		{1, 8}, {2, 8}, // bytes and packets since the last record
		{152, 8}, {153, 8}, // start and end in milliseconds
		{136, 1}, // why the record was made
	}
	fields4 = append(append([][2]uint16{{8, 4}, {12, 4}}, common...), [2]uint16{225, 4}, [2]uint16{226, 4}, [2]uint16{227, 2}, [2]uint16{228, 2})
	fields6 = append([][2]uint16{{27, 16}, {28, 16}}, common...)
)

func templates() []byte {
	b := binary.BigEndian.AppendUint16(nil, 2) // a set with templates
	b = append(b, 0, 0)
	for id, fs := range [][][2]uint16{fields4, fields6} {
		b = binary.BigEndian.AppendUint16(b, uint16(template4+id))
		b = binary.BigEndian.AppendUint16(b, uint16(len(fs)))
		for _, f := range fs {
			b = binary.BigEndian.AppendUint16(b, f[0])
			b = binary.BigEndian.AppendUint16(b, f[1])
		}
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

// records writes one record for each direction that had traffic. Both use the
// addresses of the inside, so a collector counts traffic for the device and
// not for the shared address. The outside addresses are in their own elements.
func records(f Flow, in, out uint32) [][]byte {
	reason := byte(activeTimeout)
	if f.Ended {
		reason = endOfFlow
	}
	t, r := f.Tuple, f.Reply
	type side struct {
		src, dst       netip.Addr
		sport, dport   uint16
		nsrc, ndst     netip.Addr
		nsport, ndport uint16
		in, out        uint32
		n              Count
	}
	var list [][]byte
	for _, s := range []side{
		{t.Source, t.Dest, t.SourcePort, t.DestPort, r.Dest, r.Source, r.DestPort, r.SourcePort, in, out, f.Delta[0]},
		{t.Dest, t.Source, t.DestPort, t.SourcePort, t.Dest, t.Source, t.DestPort, t.SourcePort, out, in, f.Delta[1]},
	} {
		if s.n.Packets == 0 {
			continue
		}
		b := append(s.src.AsSlice(), s.dst.AsSlice()...)
		b = binary.BigEndian.AppendUint16(b, s.sport)
		b = binary.BigEndian.AppendUint16(b, s.dport)
		b = append(b, t.Protocol)
		b = binary.BigEndian.AppendUint32(b, s.in)
		b = binary.BigEndian.AppendUint32(b, s.out)
		b = binary.BigEndian.AppendUint64(b, s.n.Bytes)
		b = binary.BigEndian.AppendUint64(b, s.n.Packets)
		b = binary.BigEndian.AppendUint64(b, uint64(f.Start.UnixMilli()))
		b = binary.BigEndian.AppendUint64(b, uint64(f.End.UnixMilli()))
		b = append(b, reason)
		if s.src.Is4() {
			b = append(append(b, s.nsrc.AsSlice()...), s.ndst.AsSlice()...)
			b = binary.BigEndian.AppendUint16(b, s.nsport)
			b = binary.BigEndian.AppendUint16(b, s.ndport)
		}
		list = append(list, b)
	}
	return list
}

// message collects records of one kind until it is sent.
type message struct {
	set   uint16
	data  []byte
	count uint32
}

type exporter struct {
	conn     net.Conn
	sequence uint32
	taught   time.Time // when the templates were last sent
}

func (e *exporter) send(m message, now time.Time) error {
	var body []byte
	teach := now.Sub(e.taught) >= templatesEvery
	if teach {
		body = templates()
	}
	if m.count > 0 {
		body = binary.BigEndian.AppendUint16(body, m.set)
		body = binary.BigEndian.AppendUint16(body, uint16(4+len(m.data)))
		body = append(body, m.data...)
	}
	if len(body) == 0 {
		return nil
	}
	b := binary.BigEndian.AppendUint16(nil, 10) // the version
	b = binary.BigEndian.AppendUint16(b, uint16(16+len(body)))
	b = binary.BigEndian.AppendUint32(b, uint32(now.Unix()))
	b = binary.BigEndian.AppendUint32(b, e.sequence)
	b = binary.BigEndian.AppendUint32(b, 1) // the only observation domain
	_ = e.conn.SetWriteDeadline(now.Add(timeout))
	if _, err := e.conn.Write(append(b, body...)); err != nil {
		return err
	}
	e.sequence += m.count
	if teach {
		e.taught = now
	}
	return nil
}

// room is what fits next to the headers and templates.
var room = maxPacket - 20 - len(templates())

// ipfix sends flow records to one collector until ctx ends.
func ipfix(ctx context.Context, s *sink, d api.FlowCollector) {
	addr := net.JoinHostPort(d.Host, strconv.Itoa(model.FlowPort(d)))
	for failures := 0; ; failures++ {
		dctx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := new(net.Dialer).DialContext(dctx, "udp", addr)
		cancel()
		if err == nil {
			before := s.status().Sent
			err = export(ctx, s, &exporter{conn: conn}, addr)
			_ = conn.Close()
			if err == nil || s.status().Sent > before {
				failures = 0
			}
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			continue // the name has another address now
		}
		s.fail(err)
		if !pause(ctx, failures) {
			return
		}
	}
}

// export returns without an error when the name of the collector got another
// address.
func export(ctx context.Context, s *sink, e *exporter, addr string) error {
	index := interfaces()
	msgs := map[bool]*message{true: {set: template4}, false: {set: template6}}
	flush := func(m *message) error {
		if err := e.send(*m, time.Now()); err != nil {
			s.drop(int(m.count))
			return err
		}
		if m.count > 0 {
			s.ok(int(m.count))
		}
		m.data, m.count = nil, 0
		return nil
	}
	t := time.NewTicker(flushEvery)
	defer t.Stop()
	looked := time.Now()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case f := <-s.flows:
			m := msgs[f.Tuple.Source.Is4()]
			for _, r := range records(f, index(f.In), index(f.Out)) {
				if len(m.data)+len(r) > room {
					if err := flush(m); err != nil {
						return err
					}
				}
				m.data = append(m.data, r...)
				m.count++
			}
		case now := <-t.C:
			for _, m := range msgs {
				if err := flush(m); err != nil {
					return err
				}
			}
			if now.Sub(looked) >= time.Minute {
				looked = now
				if u, err := net.ResolveUDPAddr("udp", addr); err == nil && !sameHost(u, e.conn.RemoteAddr()) {
					return nil
				}
			}
		}
	}
}

func sameHost(u *net.UDPAddr, now net.Addr) bool {
	n, ok := now.(*net.UDPAddr)
	return ok && n.IP.Equal(u.IP)
}

// interfaces returns a function that finds the number of an interface. The
// numbers are the same as in SNMP.
func interfaces() func(name string) uint32 {
	known, since := map[string]uint32{}, time.Now()
	return func(name string) uint32 {
		if name == "" {
			return 0
		}
		if time.Since(since) > 10*time.Second {
			clear(known)
			since = time.Now()
		}
		n, ok := known[name]
		if !ok {
			if i, err := net.InterfaceByName(name); err == nil {
				n = uint32(i.Index)
			}
			known[name] = n
		}
		return n
	}
}
