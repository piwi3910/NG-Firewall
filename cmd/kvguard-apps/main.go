// Command kvguard-apps tells the firewall rules which app a new connection
// belongs to. It runs apart from kvguardd, so that a restart of one does not
// disturb the other.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/apps"
	"github.com/azrtydxb/Kuvryn-Guard/internal/classify"
	"github.com/azrtydxb/Kuvryn-Guard/internal/websites"
)

func load(file string) (*apps.Catalog, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var own []apps.App
	if err := json.Unmarshal(b, &own); err != nil {
		return nil, err
	}
	return apps.New(own), nil
}

func main() {
	file := flag.String("apps", "/etc/kvguard/generated/apps.json", "apps of the configuration")
	filters := flag.String("web-filters", "/etc/kvguard/generated/web-filters.json", "web filters of the configuration")
	lists := flag.String("lists", websites.Dir, "directory with the lists of websites")
	socket := flag.String("socket", "/run/kvguard-apps/control.sock", "where kvguardd asks which servers are used")
	flag.Parse()
	catalog, err := load(*file)
	if err != nil {
		slog.Error("cannot read the apps", "error", err)
		os.Exit(1)
	}
	c := classify.New(catalog)
	c.Judges = websites.NewJudges(*lists)
	judge := func() {
		if f, err := websites.Load(*filters); err != nil {
			slog.Error("keeping the web filters from before", "error", err)
		} else {
			c.Judges.Use(f)
		}
	}
	judge()
	reports := classify.NewReports()
	c.Found = reports.Add
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go c.Judges.Follow(ctx)
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	go func() {
		for range reload {
			judge()
			if catalog, err := load(*file); err != nil {
				slog.Error("keeping the apps from before", "error", err)
			} else {
				c.Use(catalog)
			}
		}
	}()
	go func() {
		// Recognizing apps matters more than reports.
		if err := reports.Serve(ctx, *socket); err != nil && ctx.Err() == nil {
			slog.Error("reports will not show which servers are used", "error", err)
		}
	}()
	if err := c.Run(ctx, ready); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

// ready tells systemd, so a commit ends when apps are recognized.
func ready() {
	c, err := net.Dial("unixgram", os.Getenv("NOTIFY_SOCKET"))
	if err != nil {
		return // not started by systemd
	}
	defer c.Close()
	_, _ = c.Write([]byte("READY=1"))
}
