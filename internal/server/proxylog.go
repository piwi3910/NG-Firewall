package server

import (
	"bufio"
	"context"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// proxyRequest is a request to a published service, or a connection to one that
// does not speak HTTP.
type proxyRequest struct {
	Service, Source, Host, Status string
	Sent, Received                int64 // seen from the visitor
}

// A visitor chooses the host, so it can hold anything but a line break. What
// comes after it is found from the end.
var webLine = regexp.MustCompile(`^ngfw service=(\S+) source=(\S+) method=\S* host=(.*) path=\S* status=(-?\d+) server=\S* ms=\S* sent=(\d+)(?: user=.*)?$`)
var streamLine = regexp.MustCompile(`^ngfw service=(\S+) source=(\S+) server=\S* ms=\S* received=(\d+) sent=(\d+) end=\S*$`)

func parseProxy(line string) (proxyRequest, bool) {
	// The buffer of the proxy puts a level such as <30> in front.
	if i := strings.Index(line, "ngfw service="); i > 0 && i < 10 {
		line = line[i:]
	}
	num := func(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }
	if m := webLine.FindStringSubmatch(line); m != nil {
		if m[1] == "-" {
			m[1] = ""
		}
		if m[3] == "-" {
			m[3] = ""
		}
		return proxyRequest{Service: m[1], Source: m[2], Host: m[3], Status: m[4], Received: num(m[5])}, true
	}
	if m := streamLine.FindStringSubmatch(line); m != nil {
		return proxyRequest{Service: m[1], Source: m[2], Sent: num(m[3]), Received: num(m[4])}, true
	}
	return proxyRequest{}, false
}

// followProxy gives every request that the proxy handled to take until ctx ends.
func followProxy(ctx context.Context, socket string, active func() bool, take func(proxyRequest)) {
	for ctx.Err() == nil {
		if active() {
			readRing(ctx, socket, take)
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

func readRing(ctx context.Context, socket string, take func(proxyRequest)) {
	conn, err := new(net.Dialer).DialContext(ctx, "unix", socket)
	if err != nil {
		return
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	// New ones only, and wait for more.
	if _, err := io.WriteString(conn, "show events "+render.ProxyRing+" -w -n\n"); err != nil {
		return
	}
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		if r, ok := parseProxy(sc.Text()); ok {
			take(r)
		}
	}
}
