// Command kvguard-accelerate makes connections between sites faster. It runs only
// while the configuration asks for it.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/accelerate"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

func main() {
	config := flag.String("config", "/etc/kvguard/generated/accelerate.json", "settings, written by kvguardd")
	socket := flag.String("socket", "/run/kvguard-accelerate/control.sock", "where kvguardd asks for the state")
	flag.Parse()
	if err := run(*config, *socket); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(config, socket string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s, err := accelerate.Load(config)
	if err != nil {
		return err
	}
	p := accelerate.New(s)
	again := make(chan os.Signal, 1)
	signal.Notify(again, syscall.SIGHUP)
	go func() {
		for range again {
			s, err := accelerate.Load(config)
			if err != nil {
				slog.Error("the earlier settings stay in use", "error", err)
				continue
			}
			p.Configure(s)
		}
	}()
	return p.Run(ctx, socket, func() { store.Notify("READY=1") })
}
