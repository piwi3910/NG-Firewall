package accelerate

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/ctmark"
)

func local(t *testing.T, serve func(*net.TCPConn)) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c.(*net.TCPConn))
		}
	}()
	return unmap(l.Addr())
}

func dial(ctx context.Context, to netip.AddrPort) (*net.TCPConn, error) {
	c, err := new(net.Dialer).DialContext(ctx, "tcp4", to.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

// pair puts two proxies between a client and server. It returns where the
// client connects to, and both proxies.
func pair(t *testing.T, compress bool, server func(*net.TCPConn)) (netip.AddrPort, *Proxy, *Proxy) {
	t.Helper()
	behind := local(t, server)
	near, far := New(Settings{Compress: compress}), New(Settings{Compress: compress})
	far.dialPlain = func(ctx context.Context, _, _ netip.AddrPort) (*net.TCPConn, error) { return dial(ctx, behind) }
	line := local(t, far.fromLine)
	near.marks = func(netip.AddrPort, netip.AddrPort) (ctmark.Marks, error) { return ctmark.Marks{}, nil }
	near.dialLine = func(ctx context.Context, _, _ netip.AddrPort, _ uint32) (*net.TCPConn, error) { return dial(ctx, line) }
	return local(t, near.fromPlain), near, far
}

func echo(c *net.TCPConn) { _, _ = io.Copy(c, c); _ = c.Close() }

func random(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }

func TestCarriesEverything(t *testing.T) {
	text := bytes.Repeat([]byte("a line of a log file, much like the next one\n"), 100_000)
	mixed := append(append(append([]byte{}, text...), random(3_000_000)...), text...)
	for name, data := range map[string][]byte{
		"nothing": {}, "a byte": {1}, "text": text, "noise": random(3_000_000), "mixed": mixed,
		"TLS": append([]byte{0x16, 3, 1, 2, 0}, random(9_000_000)...), "SSH": append([]byte("SSH-2.0-x\r\n"), text...),
	} {
		for _, compress := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				to, near, _ := pair(t, compress, echo)
				c, err := dial(t.Context(), to)
				if err != nil {
					t.Fatal(err)
				}
				go func() { _, _ = c.Write(data); _ = c.CloseWrite() }()
				got, err := io.ReadAll(c)
				if err != nil || !bytes.Equal(got, data) {
					t.Fatalf("got %d of %d bytes, %v", len(got), len(data), err)
				}
				s := near.Status()
				if s.Sent != int64(len(data)) || s.Received != int64(len(data)) {
					t.Errorf("counted %+v", s)
				}
				if name == "text" && compress && s.SentLine > s.Sent/5 {
					t.Errorf("%d of %d bytes went over the line", s.SentLine, s.Sent)
				}
				if s.SentLine > s.Sent+s.Sent/100+100 {
					t.Errorf("%d bytes became %d", s.Sent, s.SentLine)
				}
			})
		}
	}
}

func TestServerSpeaksFirst(t *testing.T) {
	to, _, _ := pair(t, true, func(c *net.TCPConn) { _, _ = c.Write([]byte("220 hello")); echo(c) })
	c, err := dial(t.Context(), to)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 9)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "220 hello" {
		t.Fatalf("%q %v", b, err)
	}
	time.Sleep(3 * firstData)
	if _, err := c.Write([]byte("QUIT")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil || string(b[:4]) != "QUIT" {
		t.Fatalf("%q %v", b, err)
	}
}

// A connection that breaks on one side must not look complete on the other.
func TestBreaksAreSeen(t *testing.T) {
	to, _, _ := pair(t, true, func(c *net.TCPConn) {
		_, _ = c.Write([]byte("half of it"))
		time.Sleep(50 * time.Millisecond)
		_ = c.SetLinger(0)
		_ = c.Close()
	})
	c, err := dial(t.Context(), to)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
}

func TestRefusesNonsense(t *testing.T) {
	b := &buffer{in: make([]byte, header+blockSize), out: make([]byte, 0, blockSize)}
	// Something small that becomes far too large.
	bomb := encoder().EncodeAll(make([]byte, 50<<20), nil)
	head := make([]byte, header)
	putHeader(head, blockZstd, len(bomb))
	for name, x := range map[string][]byte{"bomb": append(head, bomb...), "kind": {9, 0, 0, 0}, "size": {0, 0xff, 0xff, 0xff}, "end with data": {3, 0, 0, 1, 1},
		"cut": {0, 0, 0, 9, 1}, "no zstd": {1, 0, 0, 2, 1, 2}} {
		if _, err := decodeBlock(io.Discard, bytes.NewReader(x), b, new(counter)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// A server that is not one of ours gets nothing from who does not greet.
	to := netip.AddrPort{}
	far := New(Settings{})
	far.dialPlain = func(context.Context, netip.AddrPort, netip.AddrPort) (*net.TCPConn, error) {
		t.Error("connected for a stranger")
		return nil, net.ErrClosed
	}
	to = local(t, far.fromLine)
	c, err := dial(t.Context(), to)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	if n, _ := io.Copy(io.Discard, c); n > 0 {
		t.Errorf("got %d bytes", n)
	}
}

// The first data can come just when nobody waits for it any more.
func TestFirstDataInTime(t *testing.T) {
	to, _, _ := pair(t, true, echo)
	for i := range 200 {
		c, err := dial(t.Context(), to)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(firstData - time.Millisecond + time.Duration(i)*10*time.Microsecond)
		_, _ = c.Write([]byte("hello"))
		_ = c.CloseWrite()
		if got, err := io.ReadAll(c); err != nil || string(got) != "hello" {
			t.Fatalf("%d: %q %v", i, got, err)
		}
	}
}
