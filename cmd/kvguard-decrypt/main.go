// Command kvguard-decrypt opens encrypted connections, so intrusion prevention
// can look into them. It runs only while a policy asks for it.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/decrypt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

func main() {
	config := flag.String("config", "/etc/kvguard/generated/decrypt.json", "settings, written by kvguardd")
	authority := flag.String("authority", "", "file with the certificate and key of the authority")
	socket := flag.String("socket", "/run/kvguard-decrypt/control.sock", "where kvguardd asks for reports")
	flag.Parse()
	if err := run(*config, *authority, *socket); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(config, authority, socket string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s, err := decrypt.Load(config)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(authority)
	if err != nil {
		return err
	}
	p, err := decrypt.New(s, b)
	if err != nil {
		return err
	}
	again := make(chan os.Signal, 1)
	signal.Notify(again, syscall.SIGHUP)
	go func() {
		for range again {
			s, err := decrypt.Load(config)
			if err != nil {
				slog.Error("the earlier settings stay in use", "error", err)
				continue
			}
			p.Configure(s)
		}
	}()
	return p.Run(ctx, socket, func() { store.Notify("READY=1") })
}
