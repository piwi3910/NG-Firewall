// Command kvguard-watchdog restarts a firewall that hangs. It feeds the watchdog of
// the machine for as long as everything answers.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/watchdog"
)

func main() {
	var h watchdog.Hang
	flag.StringVar(&h.Settings, "settings", "/etc/kvguard/generated/watchdog.json", "file with the settings")
	flag.StringVar(&h.State, "state", "/var/lib/kvguard-watchdog", "directory that outlives a restart")
	flag.StringVar(&h.Run, "run", "/run/kvguard-watchdog", "directory for the state")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := h.Loop(ctx); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}
