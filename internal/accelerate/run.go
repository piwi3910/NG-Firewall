package accelerate

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"
)

// Run serves until ctx ends. ready is called once clients can connect.
func (p *Proxy) Run(ctx context.Context, socket string, ready func()) error {
	iface := p.settings.Load().Interface
	n, path, err := newNetwork()
	if err != nil {
		return err
	}
	defer disconnect(iface)
	if err := n.connect(ctx, iface, path); err != nil {
		return err
	}
	if err := giveUp(); err != nil {
		slog.Warn("cannot give up rights that are not needed any more", "error", err)
	}
	p.dialPlain = n.dial
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	failed := make(chan error, 8)
	serve := func(l net.Listener, f func() error) {
		context.AfterFunc(ctx, func() { _ = l.Close() })
		go func() { failed <- f() }()
	}
	for _, a := range []string{"127.0.0.1", "::1"} {
		var plain net.Listener
		line, err := listen(ctx, a, LinePort, true)
		if err == nil {
			err = n.run(func() (err error) { plain, err = listen(ctx, a, plainPort, false); return err })
		}
		if err != nil {
			if a == "::1" {
				slog.Warn("IPv6 is not accelerated", "error", err)
				continue
			}
			return err
		}
		serve(line, func() error { return p.accept(line, p.fromLine) })
		serve(plain, func() error { return p.accept(plain, p.fromPlain) })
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
	go p.follow(ctx)
	go p.hello.run(ctx)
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
	mux.HandleFunc("POST /moved", func(http.ResponseWriter, *http.Request) { p.Moved() })
	return mux
}
