package linetest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	streams = 6
	// Connections start slowly. What they do before this does not count.
	warmUp = 1500 * time.Millisecond
	// A direction ends after longest, and earlier when it moved enough. On fast
	// lines a longer test costs much traffic and tells nothing new.
	longest = 8 * time.Second
	enough  = 500_000_000
	atLeast = time.Second
	chunk   = 25_000_000 // of one request
	sample  = 100 * time.Millisecond
	idleFor = 10 // requests for the delay of the idle line

	cloudflare = "https://speed.cloudflare.com"
)

// target is a server to test with.
type target struct {
	name             string
	down, up, answer string // answer is as short as possible
	origin           string
}

// targetOf returns Cloudflare, or the LibreSpeed server at address.
func targetOf(address string) target {
	if address == "" {
		return target{"Cloudflare", cloudflare + "/__down?bytes=" + strconv.Itoa(chunk), cloudflare + "/__up", cloudflare + "/__down?bytes=0", cloudflare}
	}
	name := address
	if u, err := url.Parse(address); err == nil {
		name = u.Host
	}
	a := strings.TrimSuffix(address, "/")
	return target{name, a + "/garbage.php?ckSize=" + strconv.Itoa(chunk>>20), a + "/empty.php", a + "/empty.php", ""}
}

// meter counts what its connections moved, as the kernel sees it: only what
// arrived, not what waits in a buffer.
type meter struct {
	mu    sync.Mutex
	conns map[*counted]bool
	past  uint64 // of closed connections
}

type counted struct {
	*net.TCPConn
	m    *meter
	once sync.Once
}

func (c *counted) moved() uint64 {
	var n uint64
	raw, err := c.SyscallConn()
	if err != nil {
		return 0
	}
	_ = raw.Control(func(fd uintptr) {
		if i, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			n = i.Bytes_acked + i.Bytes_received
		}
	})
	return n
}

// Close is called more than once by the HTTP client.
func (c *counted) Close() error {
	c.once.Do(func() {
		n := c.moved()
		c.m.mu.Lock()
		defer c.m.mu.Unlock()
		c.m.past += n
		delete(c.m.conns, c)
	})
	return c.TCPConn.Close()
}

func (m *meter) total() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.past
	for c := range m.conns {
		n += c.moved()
	}
	return n
}

// client returns an HTTP client whose connections leave through iface, or as
// usual without one. It never uses HTTP/2, which puts everything in one connection.
func (m *meter) client(iface string) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		if iface == "" {
			return nil
		}
		var err error
		if cerr := c.Control(func(fd uintptr) { err = syscall.BindToDevice(int(fd), iface) }); cerr != nil {
			return cerr
		}
		return os.NewSyscallError("bind to interface", err)
	}}
	p := new(http.Protocols)
	p.SetHTTP1(true)
	return &http.Client{Transport: &http.Transport{
		Protocols:             p,
		MaxIdleConnsPerHost:   streams + 1,
		DisableCompression:    true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: longest + 5*time.Second,
		WriteBufferSize:       128 << 10,
		ReadBufferSize:        128 << 10,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			t := &counted{TCPConn: c.(*net.TCPConn), m: m}
			m.mu.Lock()
			m.conns[t] = true
			m.mu.Unlock()
			return t, nil
		},
	}}
}

func check(r *http.Response) error {
	switch {
	case r.StatusCode == http.StatusTooManyRequests:
		return errors.New("the server wants no more tests for now. Try again later, or test less often")
	case r.StatusCode/100 != 2:
		return fmt.Errorf("the server answered %s", r.Status)
	}
	return nil
}

// noise is sent and can't be compressed on the way.
var noise = sync.OnceValue(func() []byte {
	b := make([]byte, 1<<20)
	_, _ = rand.Read(b)
	return b
})

type endless struct{ at int }

func (e *endless) Read(b []byte) (int, error) {
	n := copy(b, noise()[e.at:])
	e.at = (e.at + n) % len(noise())
	return n, nil
}

func (t target) fetch(ctx context.Context, c *http.Client) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, t.down, nil)
	if err != nil {
		return err
	}
	return t.do(c, r)
}

func (t target) push(ctx context.Context, c *http.Client) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, t.up, io.LimitReader(&endless{}, chunk))
	if err != nil {
		return err
	}
	r.ContentLength = chunk
	r.Header.Set("Content-Type", "application/octet-stream")
	return t.do(c, r)
}

func (t target) do(c *http.Client, r *http.Request) error {
	r.Header.Set("User-Agent", "kvguard-speed-test")
	if t.origin != "" {
		r.Header.Set("Referer", t.origin+"/")
	}
	a, err := c.Do(r)
	if u := (*url.Error)(nil); errors.As(err, &u) {
		err = u.Err // without the address, which says nothing to a person
	}
	if err != nil {
		return err
	}
	defer a.Body.Close()
	if err := check(a); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, a.Body)
	return err
}

// delay asks for nothing and tells how long the answer took, without the time
// to connect.
func (t target) delay(ctx context.Context, c *http.Client) (time.Duration, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, t.answer, nil)
	if err != nil {
		return 0, err
	}
	var asked, said time.Time
	r = r.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest:         func(httptrace.WroteRequestInfo) { asked = time.Now() },
		GotFirstResponseByte: func() { said = time.Now() },
	}))
	if err := t.do(c, r); err != nil {
		return 0, err
	}
	return max(said.Sub(asked), 0), nil
}

func median(l []time.Duration) time.Duration {
	if len(l) == 0 {
		return 0
	}
	l = slices.Clone(l)
	slices.Sort(l)
	return l[len(l)/2]
}

// jitter is the mean difference between one delay and the next.
func jitter(l []time.Duration) time.Duration {
	if len(l) < 2 {
		return 0
	}
	var sum time.Duration
	for i := range l[1:] {
		sum += (l[i+1] - l[i]).Abs()
	}
	return sum / time.Duration(len(l)-1)
}

// idle measures the delay while the test moves nothing.
func (t target) idle(ctx context.Context, c *http.Client) (middle, change time.Duration, err error) {
	var l []time.Duration
	for i := range idleFor + 1 {
		d, err := t.delay(ctx, c)
		if err != nil {
			return 0, 0, err
		}
		if i > 0 { // the first one waits for the server to wake up
			l = append(l, d)
		}
	}
	return median(l), jitter(l), nil
}

type load struct {
	mbit  float64
	delay time.Duration
	bytes uint64
}

// fill moves as much as the line takes with one, over several connections, and
// measures the delay meanwhile. now hears the speed of the moment.
func (t target) fill(ctx context.Context, iface string, one func(context.Context, *http.Client) error, now func(mbit float64)) (load, error) {
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	m := &meter{conns: map[*counted]bool{}}
	c := m.client(iface)
	defer c.CloseIdleConnections()
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	failed := make(chan error, streams)
	for range streams {
		wg.Go(func() {
			for ctx.Err() == nil {
				if err := one(ctx, c); err != nil {
					if ctx.Err() == nil {
						failed <- err
					}
					return
				}
			}
		})
	}
	began := time.Now()
	var mu sync.Mutex
	var delays []time.Duration
	wg.Go(func() { // on a connection of its own, or its answers wait behind the test
		side := (&meter{conns: map[*counted]bool{}}).client(iface)
		defer side.CloseIdleConnections()
		for ctx.Err() == nil {
			d, err := t.delay(ctx, side)
			if err != nil {
				return
			}
			if time.Since(began) > warmUp {
				mu.Lock()
				delays = append(delays, d)
				mu.Unlock()
			}
			select {
			case <-ctx.Done():
			case <-time.After(sample):
			}
		}
	})

	tick := time.NewTicker(sample)
	defer tick.Stop()
	type point struct {
		at    time.Time
		bytes uint64
	}
	last := []point{{began, 0}}
	var start, end point
	broken := 0
	var fault error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case fault = <-failed:
			// One lost connection is no reason to stop.
			if broken++; broken == streams {
				break loop
			}
		case at := <-tick.C:
			end = point{at, m.total()}
			if start.at.IsZero() && at.Sub(began) >= warmUp {
				start = end
			}
			last = append(last, end)
			if len(last) > 10 {
				last = last[1:]
			}
			now(mbit(end.bytes-last[0].bytes, end.at.Sub(last[0].at)))
			if !start.at.IsZero() && end.at.Sub(start.at) >= atLeast && end.bytes > enough {
				break loop
			}
		}
	}
	if start.at.IsZero() || end.at.Sub(start.at) < atLeast || end.bytes <= start.bytes {
		if fault == nil {
			fault = errors.New("nothing went through")
		}
		return load{bytes: end.bytes}, fault
	}
	mu.Lock()
	defer mu.Unlock()
	return load{mbit(end.bytes-start.bytes, end.at.Sub(start.at)), median(delays), end.bytes}, nil
}

func mbit(bytes uint64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(bytes) * 8 / 1e6 / d.Seconds()
}

// carried returns what an interface received and sent since it exists.
func carried(iface string) (received, sent uint64) {
	read := func(what string) uint64 {
		b, _ := os.ReadFile("/sys/class/net/" + iface + "/statistics/" + what)
		n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	return read("rx_bytes"), read("tx_bytes")
}
