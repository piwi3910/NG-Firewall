// Command kvguard-stp keeps bridges free of loops with the spanning tree protocol, as the
// file says that kvguardd writes. It reads the file again after SIGHUP.
//
//	kvguard-stp FILE
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/spanning"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: kvguard-stp FILE")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	again := make(chan os.Signal, 1)
	signal.Notify(again, syscall.SIGHUP)
	if err := spanning.Run(ctx, os.Args[1], again); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
