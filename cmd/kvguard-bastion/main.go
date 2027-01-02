// Command kvguard-bastion is the SSH bastion of Kuvryn Guard. It has no rights on
// the machine and asks the control service about everything.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/bastion"
)

var version = "development"

func main() {
	listen := flag.String("listen", ":2222", "address to listen on")
	socket := flag.String("socket", "/run/kvguard/bastion.sock", "socket of the control service")
	recordings := flag.String("recordings", "/var/lib/kvguard-bastion", "directory for recordings")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if err := run(*listen, *socket, *recordings); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run(listen, socket, recordings string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s, err := bastion.New(socket, recordings)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	slog.Info("ready", "version", version, "address", listen)
	return s.Serve(ctx, l)
}
