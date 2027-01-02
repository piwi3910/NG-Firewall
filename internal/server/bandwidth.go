package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/diag"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/system"
)

// Bandwidths gives open connections the bandwidth that the policies say now,
// after a change of the configuration and when the time of a policy starts or
// ends. The rules alone decide only about new connections.
type Bandwidths struct {
	mark func(context.Context, model.Config, func(uint32) uint32) error
	now  func() time.Time

	state string            // what decided last time
	names map[uint32]string // the bandwidth and side behind each mark, then
	apps  map[string]bool   // those that policies about apps gave, then
	knew  bool              // whether apps counted, then
}

// Bandwidths returns a new follower.
func (s *Server) Bandwidths() *Bandwidths {
	return &Bandwidths{now: time.Now, mark: func(ctx context.Context, c model.Config, change func(uint32) uint32) error {
		do := func() error {
			return diag.Mark(ctx, model.BandwidthMask, []int{model.DecryptPortDetect, model.DecryptPortBlock, model.DecryptPortCheck}, change)
		}
		if !s.FastPath {
			return do()
		}
		return s.network.recorder.Without(ctx, system.Present(render.FastPathPorts(c)), func() []string { return render.FastPathPorts(s.engine.Effective()) }, do)
	}}
}

// Follow looks at c, the running configuration, and at the clock.
func (b *Bandwidths) Follow(ctx context.Context, c model.Config) {
	used := model.UsedBandwidths(c)
	if len(used) == 0 && b.state == "" {
		return
	}
	state := ""
	names, marks, apps := map[uint32]string{}, map[string]uint32{}, map[string]bool{}
	for _, x := range used {
		n := x.Name
		if x.Receiver {
			n += " receiver"
		}
		names[x.Mark], marks[n] = n, x.Mark
	}
	if len(used) > 0 {
		now, holds := b.now(), []bool{}
		for _, p := range c.Policies {
			holds = append(holds, model.Holds(c, p.During, now))
			if m := model.PolicyBandwidth(c, p); m != 0 && len(model.List(p.Apps)) > 0 && holds[len(holds)-1] {
				apps[names[m]] = true
			}
		}
		text, _ := json.Marshal([]any{c.Policies, names, holds})
		state = string(text)
	}
	if state == b.state {
		return
	}
	was, byApp, knew := b.names, b.apps, b.knew
	if b.state == "" {
		was, byApp, knew = names, apps, true // the service just started, or nothing had a bandwidth
	}
	err := b.mark(ctx, c, func(mark uint32) uint32 {
		if len(used) == 0 {
			return 0
		}
		// The app of a connection shows only once, so what it led to stays.
		if n := was[mark&model.BandwidthMask]; n != "" && byApp[n] && apps[n] {
			return marks[n]
		}
		// It started after the change, before this looked.
		if !knew && render.AppDecided(mark) && apps[names[mark&model.BandwidthMask]] {
			return mark & model.BandwidthMask
		}
		return model.BandwidthAgain
	})
	if err != nil && ctx.Err() == nil {
		slog.Error("open connections keep the bandwidth they had", "error", err)
	}
	b.state, b.names, b.apps, b.knew = state, names, apps, model.IdentifiesApps(c)
}

func (s *Server) GetBandwidthStatus(ctx context.Context, _ api.GetBandwidthStatusRequestObject) (api.GetBandwidthStatusResponseObject, error) {
	counts, err := system.Counts(ctx)
	if err != nil {
		return nil, fail(http.StatusServiceUnavailable, "The firewall rules are not loaded")
	}
	out := api.GetBandwidthStatus200JSONResponse{}
	for _, b := range model.UsedBandwidths(s.engine.Effective()) {
		if slices.ContainsFunc(out, func(o api.BandwidthStatus) bool { return o.Name == b.Name }) {
			continue // used for senders and receivers
		}
		of := func(what string) system.Count { return counts[render.BandwidthCounter(b.Name, what)] }
		out = append(out, api.BandwidthStatus{Name: b.Name, UploadBytes: of("up").Bytes, DownloadBytes: of("down").Bytes, DroppedPackets: of("lost").Packets})
	}
	return out, nil
}
