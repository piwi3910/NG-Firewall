// Command kvguard-forward is the proxy that devices are set to use, for web, FTP
// and SOCKS. It runs only while the configuration asks for it.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/forward"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

func main() {
	config := flag.String("config", "/etc/kvguard/generated/forward.json", "settings, written by kvguardd")
	socket := flag.String("socket", "/run/kvguard-forward/control.sock", "where kvguardd asks for the state")
	flag.Parse()
	if err := run(*config, *socket); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(config, socket string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s, err := forward.Load(config)
	if err != nil {
		return err
	}
	p := forward.New(s)
	again := make(chan os.Signal, 1)
	signal.Notify(again, syscall.SIGHUP)
	go func() {
		for range again {
			s, err := forward.Load(config)
			if err != nil {
				slog.Error("the earlier settings stay in use", "error", err)
				continue
			}
			if !p.Configure(s) {
				// Other zones need other interfaces. The service manager starts
				// it again at once.
				slog.Info("starting again for other zones")
				stop()
			}
		}
	}()
	return p.Run(ctx, socket, func() { store.Notify("READY=1") })
}
