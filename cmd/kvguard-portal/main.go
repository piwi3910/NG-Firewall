// Command kvguard-portal is the service behind the SSL VPN portal of Kuvryn Guard. It
// has no rights on the machine and asks the control service about everything.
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

	"github.com/azrtydxb/Kuvryn-Guard/internal/portal"
)

var version = "development"

func main() {
	listen := flag.String("listen", "127.0.0.1:28019", "address where the proxy asks")
	socket := flag.String("socket", "/run/kvguard/portal.sock", "socket of the control service")
	ssh := flag.String("ssh", "/run/kvguard/bastion.sock", "socket of the control service for SSH")
	recordings := flag.String("recordings", "/var/lib/kvguard-bastion", "directory for recordings")
	web := flag.String("web", "/usr/share/kvguard/portal", "directory with the page")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	l, err := net.Listen("tcp", *listen)
	if err == nil {
		slog.Info("ready", "version", version, "address", *listen)
		err = portal.New(*socket, *ssh, *recordings, os.DirFS(*web)).Serve(ctx, l)
	}
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}
