package classify

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

// The numbers that the classifier and the firewall rules share.
const (
	// Queue has packets from the side that opened the connection, Queue+1
	// the answers.
	Queue = 300
	// AppMask is where a packet carries the number of its app, counted from
	// 1. The rules see it when the packet passes them again.
	AppMask = 0x00000fff
	// Seen is on packets that did not tell enough yet.
	Seen = 0x00002000
	// SiteQueue has packets whose policy has a web filter. The number of the
	// filter, counted from 1, is where the app was. The answer is a bit next to
	// the app.
	SiteQueue = Queue + 2
	Passed    = 0x00080000
	Blocked   = 0x00100000
)

const (
	maxFlows = 1 << 16
	forget   = time.Minute
)

type key struct {
	proto          uint8
	client, server netip.AddrPort
}

type flow struct {
	*apps.Flow
	started time.Time
	app     uint32 // number, when an answer already told it
	site
}

// site is what a connection says about the website it is for.
type site struct {
	host string
	web  bool // for a website, also when host is empty
}

type identified struct {
	site
	app uint32
	at  time.Time
}

// Classifier remembers the connections whose app is not known yet.
type Classifier struct {
	mu      sync.Mutex
	catalog *apps.Catalog
	flows   map[key]*flow
	swept   time.Time
	// sites has the connections that a web filter may ask about next.
	sites map[key]identified

	// Judges has the web filters.
	Judges *websites.Judges
	// Found hears which app and server a connection has. It must return quickly.
	Found func(Report)
}

// New returns a classifier for the apps of c.
func New(c *apps.Catalog) *Classifier {
	return &Classifier{catalog: c, flows: map[key]*flow{}, sites: map[key]identified{}, Judges: websites.NewJudges("")}
}

// Use changes the known apps.
func (c *Classifier) Use(catalog *apps.Catalog) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.catalog = catalog
}

// Number returns what packets of an app carry.
func Number(c *apps.Catalog, app string) uint32 {
	i, ok := c.Find(app)
	if !ok {
		i, _ = c.Find(apps.Unknown)
	}
	return uint32(i + 1)
}

// judge decides about a packet of a connection without a known app.
func (c *Classifier) judge(fromClient bool, mark uint32, b []byte, now time.Time) (verdict, newMark uint32) {
	mark &^= AppMask | Seen
	h, ok := header(b)
	if !ok {
		return c.answer(fromClient, mark, c.number(apps.Unknown))
	}
	k := key{h.proto, h.src, h.dst}
	if !fromClient {
		k.client, k.server = h.dst, h.src
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(now)
	f := c.flows[k]
	if f == nil {
		if len(c.flows) >= maxFlows {
			return c.answer(fromClient, mark, Number(c.catalog, apps.Unknown))
		}
		f = &flow{Flow: c.catalog.NewFlow(h.proto, k.server.Port()), started: now}
		c.flows[k] = f
	}
	if f.app == 0 {
		if r, ok := f.Add(fromClient, h.seq, h.data); ok {
			f.app, f.site = Number(c.catalog, r.App), site{r.Host, r.App == "web"}
			if c.Found != nil && r.Host != "" {
				c.Found(Report{Protocol: h.proto, Source: k.client.Addr().String(), SourcePort: int(k.client.Port()), Dest: k.server.Addr().String(), DestPort: int(k.server.Port()), Host: r.Host})
			}
		}
	}
	if f.app != 0 && fromClient {
		delete(c.flows, k)
		if c.Judges.Any() && len(c.sites) < maxFlows {
			c.sites[k] = identified{f.site, f.app, now}
		}
	}
	return c.answer(fromClient, mark, f.app)
}

// judgeSite lets a web filter decide about a packet that judge sent through
// the rules, and sends it there again.
func (c *Classifier) judgeSite(mark uint32, b []byte) (verdict, newMark uint32) {
	number := int(mark&AppMask) - 1
	mark &^= AppMask | Passed | Blocked
	h, _ := header(b)
	k := key{h.proto, h.src, h.dst}
	c.mu.Lock()
	s, ok := c.sites[k]
	delete(c.sites, k)
	if !ok {
		s.app = Number(c.catalog, apps.Unknown)
	}
	c.mu.Unlock()
	if blocked, _ := c.Judges.Number(number, s.host, s.web); blocked {
		return repeat, mark | s.app | Blocked
	}
	return repeat, mark | s.app | Passed
}

func (c *Classifier) number(app string) uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Number(c.catalog, app)
}

// answer sends a packet with a known app through the rules again. Policies are
// about the side that opened the connection, so an answer waits for that side.
func (c *Classifier) answer(fromClient bool, mark, app uint32) (uint32, uint32) {
	if app == 0 || !fromClient {
		return accept, mark | Seen
	}
	return repeat, mark | app
}

func (c *Classifier) sweep(now time.Time) {
	if now.Sub(c.swept) < forget/4 {
		return
	}
	c.swept = now
	for k, f := range c.flows {
		if now.Sub(f.started) > forget {
			delete(c.flows, k)
		}
	}
	for k, s := range c.sites {
		if now.Sub(s.at) > forget {
			delete(c.sites, k)
		}
	}
}

// Run answers the kernel until ctx ends. It calls ready once packets arrive.
func (c *Classifier) Run(ctx context.Context, ready func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var queues []*queue
	for i := range uint16(3) {
		q, err := openQueue(Queue + i)
		if err != nil {
			return err
		}
		queues = append(queues, q)
	}
	errs := make(chan error, len(queues))
	for i, q := range queues {
		go func() {
			errs <- q.run(ctx, func(mark uint32, b []byte) (uint32, uint32) {
				if q.number == SiteQueue {
					return c.judgeSite(mark, b)
				}
				return c.judge(i == 0, mark, b, time.Now())
			})
		}()
	}
	ready()
	err := <-errs
	cancel()
	for range len(queues) - 1 {
		<-errs
	}
	return err
}

type head struct {
	proto    uint8
	src, dst netip.AddrPort
	seq      uint32
	data     []byte
}

// header reads the addresses, ports and data of an IP packet.
func header(b []byte) (h head, ok bool) {
	if len(b) < 20 {
		return h, false
	}
	var src, dst netip.Addr
	switch b[0] >> 4 {
	case 4:
		n := int(b[0]&15) * 4
		if n < 20 || len(b) < n {
			return h, false
		}
		h.proto = b[9]
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		// Short packets are filled up, which is not data.
		if total := int(binary.BigEndian.Uint16(b[2:])); total >= n && total < len(b) {
			b = b[:total]
		}
		b = b[n:]
	case 6:
		if len(b) < 40 {
			return h, false
		}
		h.proto = b[6]
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		b = b[40:]
		for h.proto == 0 || h.proto == 43 || h.proto == 60 { // options and routing
			if len(b) < 8 || len(b) < int(b[1])*8+8 {
				return h, false
			}
			h.proto, b = b[0], b[int(b[1])*8+8:]
		}
	default:
		return h, false
	}
	h.src, h.dst = netip.AddrPortFrom(src, 0), netip.AddrPortFrom(dst, 0)
	switch h.proto {
	case apps.TCP:
		if len(b) < 20 || int(b[12]>>4)*4 > len(b) || b[12]>>4 < 5 {
			return h, false
		}
		h.seq, h.data = binary.BigEndian.Uint32(b[4:]), b[int(b[12]>>4)*4:]
	case apps.UDP:
		if len(b) < 8 {
			return h, false
		}
		h.data = b[8:]
	default:
		return h, true
	}
	h.src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(b))
	h.dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(b[2:]))
	return h, true
}
