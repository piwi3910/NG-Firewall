package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/alert"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/mdns"
	"github.com/azrtydxb/Kuvryn-Guard/internal/mld"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/sdwan"
	"github.com/azrtydxb/Kuvryn-Guard/internal/server"
	"github.com/azrtydxb/Kuvryn-Guard/internal/shape"
	"github.com/azrtydxb/Kuvryn-Guard/internal/spanning"
	"github.com/azrtydxb/Kuvryn-Guard/internal/tune"
)

// follower keeps something on the machine in line with the configuration. It
// is called again and again, because interfaces come and go, and must be cheap
// when nothing changed.
type follower interface {
	Follow(ctx context.Context, c model.Config)
}

// background runs the services that are part of this program.
func background(ctx context.Context, e *engine.Engine, s *server.Server, units bool, state, run string) {
	alerts := s.Alerts()
	events.Subscribe(alerts.Receive)
	go alerts.Run(ctx)
	fs := []follower{&shape.Shaper{}, &sdwan.Classes{}, &mdns.Repeater{}, &mld.Proxy{}, s.DynamicDNS(), alerts, s.Threats, s.Mobile, s.Ups, s.Clock, s.Leavers(), s.Hours(), s.Bandwidths()}
	if units {
		fs = append(fs, tune.New(filepath.Join(run, "tune.json")))
	}
	watch := alert.NewWatcher()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for n := 0; ; n++ {
		c, v := e.Running()
		c = model.Effective(c)
		here := e.Here()
		for _, f := range fs {
			f.Follow(ctx, here)
		}
		s.Incidents.Follow(c)
		if n%5 == 0 {
			// Containers, recordings and updates share the disk of the logs.
			st := alert.State{Config: c, Version: v, Fault: e.Fault(), Disks: []string{"/", state, "/var/log"}, Guarded: spanning.Guarded()}
			if units {
				st.Units = e.Units()
			}
			watch.Look(ctx, st)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
