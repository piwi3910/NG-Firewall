package telemetry

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

const local0 = 16

// line writes r as RFC 5424 wants it.
func line(r Record, host string) string {
	return fmt.Sprintf("<%d>1 %s %s ngfw - %s - %s", local0*8+r.Severity, r.Time.UTC().Format("2006-01-02T15:04:05.000000Z"), host, r.Kind, r)
}

func dialSyslog(ctx context.Context, d api.LogServer) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addr := net.JoinHostPort(d.Host, strconv.Itoa(model.LogPort(d)))
	switch d.Protocol {
	case api.LogServerProtocolUdp:
		return new(net.Dialer).DialContext(ctx, "udp", addr)
	case api.LogServerProtocolTcp:
		return new(net.Dialer).DialContext(ctx, "tcp", addr)
	}
	c, err := tlsConfig(d.Certificate)
	if err != nil {
		return nil, err
	}
	return (&tls.Dialer{Config: c}).DialContext(ctx, "tcp", addr)
}

// syslog sends to one server until ctx ends. An entry that fails is sent again
// on the next connection.
func syslog(ctx context.Context, s *sink, d api.LogServer, host string) {
	var next *Record
	for failures := 0; ; failures++ {
		conn, err := dialSyslog(ctx, d)
		if err == nil {
			before := s.status().Sent
			next, err = feed(ctx, s, d, conn, host, next)
			_ = conn.Close()
			if s.status().Sent > before {
				failures = 0
			}
		}
		if ctx.Err() != nil {
			return
		}
		s.fail(err)
		if !pause(ctx, failures) {
			return
		}
	}
}

// feed sends entries, first the one that failed before. It returns the entry
// that could not be sent.
func feed(ctx context.Context, s *sink, d api.LogServer, conn net.Conn, host string, next *Record) (*Record, error) {
	udp := d.Protocol == api.LogServerProtocolUdp
	// The server never answers, but this notices when it goes away.
	gone := make(chan error, 1)
	if !udp {
		go func() {
			_, err := io.Copy(io.Discard, conn)
			if err == nil {
				err = errors.New("the server closed the connection")
			}
			gone <- err
		}()
		// Connected, even when there is nothing to send yet.
		s.fail(nil)
	}
	for {
		if next == nil {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case err := <-gone:
				return nil, err
			case r := <-s.logs:
				next = &r
			}
		}
		msg := line(*next, host)
		if !udp {
			// The length comes first, so an entry can hold anything.
			msg = strconv.Itoa(len(msg)) + " " + msg
		}
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := io.WriteString(conn, msg); err != nil {
			return next, err
		}
		next = nil
		s.ok(1)
	}
}
