package decoy

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestDecoy(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	said := make(chan string, 1)
	m := New(func(from netip.Addr, text string) { said <- from.String() + " " + text })
	m.port = port
	m.where = func(*net.TCPConn) (netip.AddrPort, error) { return netip.MustParseAddrPort("192.0.2.250:22"), nil }
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	m.Running(model.Config{Decoy: &api.Decoy{Enabled: model.Ptr(true), Addresses: &[]string{"192.0.2.250"}}})
	dial := func() (net.Conn, error) { return net.DialTimeout("tcp", address, time.Second) }
	var c net.Conn
	for range 100 {
		if c, err = dial(); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if s, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.HasPrefix(s, "SSH-2.0") {
		t.Errorf("it says %q %v", s, err)
	}
	if s := <-said; s != "127.0.0.1 Connected to the decoy 192.0.2.250, port 22 (SSH)" {
		t.Error(s)
	}
	m.Running(model.Config{})
	for range 100 {
		x, err := dial()
		if err != nil {
			stop()
			<-done
			return
		}
		_ = x.Close()
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("it still answers after it was turned off")
}
