package main

import (
	"context"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/alert"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/mdns"
	"github.com/piwi3910/NG-Firewall/internal/mld"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/server"
	"github.com/piwi3910/NG-Firewall/internal/shape"
)

// follower keeps something on the machine in line with the configuration. It
// is called again and again, because interfaces come and go, and must be cheap
// when nothing changed.
type follower interface {
	Follow(ctx context.Context, c model.Config)
}

// background runs the services that are part of this program.
func background(ctx context.Context, e *engine.Engine, s *server.Server, units bool, state string) {
	alerts := s.Alerts()
	events.Subscribe(alerts.Receive)
	go alerts.Run(ctx)
	fs := []follower{&shape.Shaper{}, &mdns.Repeater{}, &mld.Proxy{}, s.DynamicDNS(), alerts, s.Threats, s.Mobile, s.Ups, s.Leavers(), s.Hours(), s.Bandwidths(), s.Keywords}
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
		if n%5 == 0 {
			// Containers, recordings and updates share the disk of the logs.
			st := alert.State{Config: c, Version: v, Fault: e.Fault(), Disks: []string{"/", state, "/var/log"}}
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
