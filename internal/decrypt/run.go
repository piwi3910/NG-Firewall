package decrypt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Where the packets between the two halves are looked up.
const (
	routeTable   = "5310"
	rulePriority = "400"
)

// steer keeps the packets between the two halves on this machine, whatever
// address they have.
func steer(ctx context.Context) error {
	mark := fmt.Sprintf("%#x/%#x", Mark, Mark)
	for _, f := range []string{"-4", "-6"} {
		ip := func(args ...string) error {
			if out, err := exec.CommandContext(ctx, "ip", append([]string{f}, args...)...).CombinedOutput(); err != nil {
				return fmt.Errorf("ip %s %v: %w: %s", f, args, err, out)
			}
			return nil
		}
		_ = ip("rule", "del", "fwmark", mark, "lookup", routeTable, "priority", rulePriority)
		if err := errors.Join(ip("route", "replace", "local", "default", "dev", "lo", "table", routeTable),
			ip("rule", "add", "fwmark", mark, "lookup", routeTable, "priority", rulePriority)); err != nil {
			if f == "-6" {
				slog.Warn("IPv6 is not decrypted", "error", err)
				continue
			}
			return err
		}
	}
	return nil
}

func unsteer() {
	mark := fmt.Sprintf("%#x/%#x", Mark, Mark)
	for _, f := range []string{"-4", "-6"} {
		_ = exec.Command("ip", f, "rule", "del", "fwmark", mark, "lookup", routeTable, "priority", rulePriority).Run()
		_ = exec.Command("ip", f, "route", "flush", "table", routeTable).Run()
	}
}

// Run serves until ctx ends. ready is called once clients can connect.
func (p *Proxy) Run(ctx context.Context, socket string, ready func()) error {
	s := p.settings.Load()
	if err := steer(ctx); err != nil {
		return err
	}
	defer unsteer()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go p.judges.Follow(ctx)
	failed := make(chan error, 8)
	serve := func(l net.Listener, f func() error) {
		context.AfterFunc(ctx, func() { _ = l.Close() })
		go func() { failed <- f() }()
	}
	for i, a := range []string{"127.0.0.1", "::1"} {
		l, err := listenClear(ctx, net.JoinHostPort(a, strconv.Itoa(s.Clear)))
		if err != nil {
			if i > 0 {
				slog.Warn("IPv6 is not decrypted", "error", err)
				continue
			}
			return err
		}
		serve(l, func() error { return p.AcceptClear(l) })
	}
	lc := net.ListenConfig{}
	lc.SetMultipathTCP(false)
	type door struct {
		port int
		way  Way
	}
	doors := []door{{s.Detect, Way{Mark: s.DetectMark, Tls: api.PolicyTlsOpen}}, {s.Block, Way{Mark: s.BlockMark, Tls: api.PolicyTlsOpen}},
		{s.Check, Way{Tls: api.PolicyTlsCheck}}, {s.Servers, Way{Tls: api.PolicyTlsOwnServers}}}
	// Always open, because the settings can change without a new start.
	for _, m := range []api.AntivirusMode{api.AntivirusModeDetect, api.AntivirusModeBlock} {
		doors = append(doors, door{model.ScanPortsOpen[m], Way{Tls: api.PolicyTlsOpen, Scan: m}}, door{model.ScanPortsPlain[m], Way{Scan: m}})
	}
	for _, x := range doors {
		if lc.Control = nil; x.way.Tls == api.PolicyTlsOwnServers {
			lc.Control = visited
		}
		l, err := lc.Listen(ctx, "tcp", ":"+strconv.Itoa(x.port))
		if err != nil {
			return err
		}
		serve(l, func() error { return p.Accept(l, x.way) })
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	h := &http.Server{Handler: p.handler(), ReadHeaderTimeout: 5 * time.Second}
	serve(l, func() error { return h.Serve(l) })
	ready()
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		return err
	}
}

// handler answers kvguardd, which is the only one that can open the socket.
func (p *Proxy) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(p.Status()) })
	mux.HandleFunc("GET /scans", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(p.scanner.Counts()) })
	mux.HandleFunc("PUT /authority", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err == nil {
			err = p.Sign(b)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
		}
	})
	mux.HandleFunc("PUT /certificates", func(w http.ResponseWriter, r *http.Request) {
		var l [][]byte
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&l); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.Own(l)
	})
	mux.HandleFunc("DELETE /learned", func(w http.ResponseWriter, _ *http.Request) { p.Forget() })
	mux.HandleFunc("GET /reports", func(w http.ResponseWriter, r *http.Request) {
		out := json.NewEncoder(w)
		flush := http.NewResponseController(w)
		_ = flush.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case x := <-p.reports:
				if out.Encode(x) != nil || flush.Flush() != nil {
					return
				}
			}
		}
	})
	return mux
}
