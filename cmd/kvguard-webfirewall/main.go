// Command kvguard-webfirewall looks for attacks in requests to published
// services. It runs only while a service asks for it.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall"
	"github.com/azrtydxb/Kuvryn-Guard/internal/webfirewall/engine"
)

func main() {
	config := flag.String("config", "/etc/kvguard/generated/webfirewall.json", "settings, written by kvguardd")
	socket := flag.String("socket", "/run/kvguard-webfirewall/control.sock", "where kvguardd asks for reports")
	flag.Parse()
	if err := run(*config, *socket); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(config, socket string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s, err := webfirewall.Load(config)
	if err != nil {
		return err
	}
	p, err := engine.New(s)
	if err != nil {
		return err
	}
	again := make(chan os.Signal, 1)
	signal.Notify(again, syscall.SIGHUP)
	go func() {
		for range again {
			s, err := webfirewall.Load(config)
			if err == nil {
				err = p.Configure(s)
			}
			if err != nil {
				slog.Error("the earlier settings stay in use", "error", err)
			}
		}
	}()
	return p.Run(ctx, s.Listen, socket, func() { store.Notify("READY=1") })
}
