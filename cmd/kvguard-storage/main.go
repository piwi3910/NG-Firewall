// Command kvguard-storage connects the disks of containers and virtual machines that are
// on a NAS. It runs only while the configuration has a storage profile.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage/worker"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

func main() {
	config := flag.String("config", "/etc/kvguard/generated/storage.json", "settings, written by kvguardd")
	socket := flag.String("socket", storage.Socket, "where kvguardd asks for the state")
	dir := flag.String("dir", storage.Dir, "where to mount")
	state := flag.String("state", storage.StateDir, "what has to last")
	run := flag.String("run", "/run/kvguard-storage", "what has to be known until the next start of the machine")
	driver := flag.String("truenas-driver", storage.Driver, "the CSI driver for TrueNAS")
	flag.Parse()
	var err error
	switch flag.Arg(0) {
	case "":
		err = serve(*config, *socket, worker.New(*dir, *state, *run, *driver))
	case "test":
		err = test(*dir, *state, *run)
	case "helper":
		err = worker.Helper(flag.Arg(1), os.Stdin, os.Stdout)
	default:
		err = fmt.Errorf("%q is not known", flag.Arg(0))
	}
	if err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func serve(config, socket string, d *worker.Daemon) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s, err := worker.Load(config)
	if err != nil {
		return err
	}
	d.Configure(s)
	again := make(chan os.Signal, 1)
	signal.Notify(again, syscall.SIGHUP)
	go func() {
		for range again {
			s, err := worker.Load(config)
			if err != nil {
				slog.Error("the earlier settings stay in use", "error", err)
				continue
			}
			d.Configure(s)
		}
	}()
	if err := d.Run(ctx, socket, func() { store.Notify("READY=1") }); err != nil {
		return err
	}
	// An update starts this again, and the disks go on meanwhile. Otherwise they go too.
	_, err = os.Stat(config)
	d.Leave(os.IsNotExist(err))
	return nil
}

// test reads a profile, and tells whether it works. It runs in a unit of its own, whose
// mounts end with it.
func test(dir, state, run string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var p storage.Profile
	if err := json.NewDecoder(os.Stdin).Decode(&p); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(worker.Test(ctx, dir, state, run, p))
}
