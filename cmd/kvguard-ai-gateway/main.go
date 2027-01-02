// Command kvguard-ai-gateway is where devices reach the AI gateway. It runs only
// while the gateway is on.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/aigateway/front"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

func main() {
	listen := flag.String("listen", ":4000", "address for devices")
	upstream := flag.String("upstream", "http://127.0.0.1:5304", "address of Fast LLM Proxy")
	socket := flag.String("socket", "/run/kvguard-ai-gateway/control.sock", "where kvguardd says who is who")
	taken := flag.String("taken", "/run/kvguard-ai-gateway/taken.sock", "where requests arrive that were on their way to a service")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	u, err := url.Parse(*upstream)
	if err == nil {
		err = front.New(u).Run(ctx, *listen, *socket, *taken, func() { store.Notify("READY=1") })
	}
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}
