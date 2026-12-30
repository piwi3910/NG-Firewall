package main

import (
	"context"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/alert"
	"github.com/piwi3910/NG-Firewall/internal/engine"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/mdns"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/objects"
	"github.com/piwi3910/NG-Firewall/internal/render"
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
	fs := []follower{&shape.Shaper{}, &mdns.Repeater{}, s.DynamicDNS(), alerts, s.Threats, s.Mobile, s.Ups}
	watch := alert.NewWatcher()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for n := 0; ; n++ {
		c, v := e.Running()
		for _, f := range fs {
			f.Follow(ctx, c)
		}
		if n%5 == 0 {
			st := alert.State{Config: c, Version: v, Fault: e.Fault(), Disks: []string{"/", state}}
			if units {
				for _, u := range render.Render(c, objects.Contents{}).Units {
					st.Units = append(st.Units, u.Name)
				}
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
