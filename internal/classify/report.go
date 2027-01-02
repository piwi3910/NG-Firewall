package classify

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"time"
)

// Report tells which server a connection is for, by the name the client used.
type Report struct {
	Protocol   uint8  `json:"protocol"`
	Source     string `json:"source"`
	SourcePort int    `json:"sourcePort"`
	Dest       string `json:"destination"`
	DestPort   int    `json:"destinationPort"`
	Host       string `json:"host"`
}

const maxReports = 4096

// Reports gives what the classifier finds to kvguardd.
type Reports chan Report

// NewReports makes a queue. The oldest makes room when nobody listens.
func NewReports() Reports { return make(Reports, maxReports) }

// Add never waits.
func (q Reports) Add(r Report) {
	for {
		select {
		case q <- r:
			return
		default:
		}
		select {
		case <-q:
		default:
		}
	}
}

// Serve answers at a socket until ctx ends.
func (q Reports) Serve(ctx context.Context, socket string) error {
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /reports", func(w http.ResponseWriter, r *http.Request) {
		out := json.NewEncoder(w)
		flush := http.NewResponseController(w)
		_ = flush.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case x := <-q:
				if out.Encode(x) != nil || flush.Flush() != nil {
					return
				}
			}
		}
	})
	s := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	context.AfterFunc(ctx, func() { _ = s.Close() })
	return s.Serve(l)
}

// Listen gives the reports at a socket to take until ctx ends. It tries again
// while the classifier does not run. active says whether to try at all.
func Listen(ctx context.Context, socket string, active func() bool, take func(Report)) {
	c := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		},
	}}
	for ctx.Err() == nil {
		if active() {
			listen(ctx, c, take)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

func listen(ctx context.Context, c *http.Client, take func(Report)) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://classifier/reports", nil)
	if err != nil {
		return
	}
	r, err := c.Do(req)
	if err != nil {
		return
	}
	defer r.Body.Close()
	in := json.NewDecoder(r.Body)
	for {
		var x Report
		if in.Decode(&x) != nil {
			return
		}
		take(x)
	}
}
