package cluster

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/net/ipv6"

	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// beat is what members send each other all the time, on all interfaces.
type beat struct {
	Key string `json:"key"` // of the sender
	// Run is new each time the sender starts, and Number goes up. Heard is the
	// Run of the receiver. Together they keep recorded messages from counting.
	Run     string   `json:"run"`
	Number  uint64   `json:"number"`
	Heard   string   `json:"heard"`
	Members []string `json:"members"` // their keys
	Leaving bool     `json:"leaving,omitempty"`
	View    view     `json:"view"`
}

func seal(b beat, secret string) []byte {
	j, err := json.Marshal(b)
	if err != nil {
		panic(err)
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(j)
	return append(m.Sum(nil), j...)
}

func unseal(p []byte, secret string) (beat, error) {
	var b beat
	if len(p) < sha256.Size {
		return b, errors.New("too short")
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(p[sha256.Size:])
	if !hmac.Equal(m.Sum(nil), p[:sha256.Size]) {
		return b, errors.New("not from this cluster")
	}
	return b, json.Unmarshal(p[sha256.Size:], &b)
}

// packet is a message and when it came.
type packet struct {
	data []byte
	at   time.Time
}

// radio sends and receives beats. It repeats the last one by itself, so that a
// slow command does not look like a failure to the other member.
type radio struct {
	conn  *ipv6.PacketConn
	group *net.UDPAddr
	In    chan packet

	mu     sync.Mutex
	joined map[int]bool // only for find
	ways   []int        // interfaces with a connection, see find
	number uint64
	beat   beat
	secret string
	ifaces []string
	told   time.Time // when beat was set
	closed bool
	found  bool // find has looked at the interfaces
}

// stuck is after how long without news from the Agent the radio stops, because
// this member does not work any more. Changing many interfaces takes seconds on
// a slow machine, while its addresses go on working.
const stuck = 30 * time.Second

func newRadio() (*radio, error) {
	c, err := net.ListenPacket("udp6", net.JoinHostPort("::", port(model.ClusterHeartbeatPort)))
	if err != nil {
		return nil, err
	}
	r := &radio{conn: ipv6.NewPacketConn(c), group: &net.UDPAddr{IP: net.ParseIP(model.ClusterGroup), Port: model.ClusterHeartbeatPort}, joined: map[int]bool{}, In: make(chan packet, 256)}
	_ = r.conn.SetMulticastLoopback(false)
	_ = r.conn.SetMulticastHopLimit(1)
	go func() {
		defer close(r.In)
		buf := make([]byte, 4096)
		for {
			n, _, _, err := r.conn.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case r.In <- packet{append([]byte(nil), buf[:n]...), time.Now()}:
			default: // someone floods us, and the next one says the same
			}
		}
	}()
	go r.find()
	go func() {
		t := time.NewTicker(beatEvery)
		defer t.Stop()
		for range t.C {
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				return
			}
			if !r.beat.Leaving && time.Since(r.told) < stuck {
				r.send()
			}
			r.mu.Unlock()
		}
	}()
	return r, nil
}

func (r *radio) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	_ = r.conn.Close()
}

// ready reports whether beats go out, as far as there are connections.
func (r *radio) ready() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.found
}

// quiet ends the repeats.
func (r *radio) quiet() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.told = time.Time{}
}

// say sets what the other member hears from now on. With now, it hears it at once.
func (r *radio) say(b beat, secret string, ifaces []string, now bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.beat, r.secret, r.ifaces, r.told = b, secret, ifaces, time.Now()
	if now {
		r.send()
	}
}

// send needs the mutex.
func (r *radio) send() {
	r.number++
	b := r.beat
	b.Number = r.number
	p := seal(b, r.secret)
	for _, i := range r.ways {
		_ = r.conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		_, _ = r.conn.WriteTo(p, &ipv6.ControlMessage{IfIndex: i}, r.group)
	}
}

// find keeps the list of interfaces to send on, and listens on them. While the
// kernel makes or removes an interface it can take seconds to answer about any
// of them, so this is apart from sending.
func (r *radio) find() {
	for {
		r.mu.Lock()
		names, closed := r.ifaces, r.closed
		r.mu.Unlock()
		if closed {
			return
		}
		var ways []int
		for _, name := range names {
			i, err := net.InterfaceByName(name)
			if err != nil || i.Flags&net.FlagUp == 0 {
				continue
			}
			if !r.joined[i.Index] {
				if err := r.conn.JoinGroup(i, r.group); err != nil {
					slog.Debug("cannot listen for the other member", "interface", name, "error", err)
				} else {
					r.joined[i.Index] = true
				}
			}
			// Without a cable, sending would wait or fail, and nobody hears it.
			if i.Flags&net.FlagRunning != 0 {
				ways = append(ways, i.Index)
			}
		}
		r.mu.Lock()
		r.ways, r.found = ways, r.found || len(names) > 0
		r.mu.Unlock()
		time.Sleep(beatEvery)
	}
}
