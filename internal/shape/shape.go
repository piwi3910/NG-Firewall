// Package shape keeps the queues of internet connections short, so calls and
// games stay smooth while the line is full. It uses CAKE: directly for sent
// packets, and through a helper interface for received ones.
package shape

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

const (
	helperPrefix    = "shp-"
	defaultOverhead = 44
)

// Shaper puts the shaping of a configuration in force.
type Shaper struct {
	done map[string]string // what is in force, per interface
}

func helper(name string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return fmt.Sprintf("%s%08x", helperPrefix, h.Sum32())
}

func run(ctx context.Context, line string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	f := strings.Fields(line)
	if out, err := exec.CommandContext(ctx, f[0], f[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", line, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// commands writes the shaper for one connection. What a policy decided about the
// priority of a connection comes before the mark (DSCP) in its packets.
func commands(s api.Shaping, first []render.BandwidthPriority) []string {
	overhead := defaultOverhead
	if s.Overhead != nil {
		overhead = *s.Overhead
	}
	h := helper(s.Interface)
	cake := func(dev string, mbit int, more string) string {
		return fmt.Sprintf("tc qdisc replace dev %s root handle 1: cake bandwidth %dmbit diffserv4 nat overhead %d %s", dev, mbit, overhead, more)
	}
	up := "tc filter replace dev " + s.Interface + " parent ffff: protocol all prio "
	redirect := "action mirred egress redirect dev " + h
	out := []string{
		cake(s.Interface, s.UploadMbit, "dual-srchost"),
		"ip link set " + h + " up",
		cake(h, s.DownloadMbit, "dual-dsthost ingress"),
		"tc qdisc replace dev " + s.Interface + " handle ffff: ingress",
	}
	if len(first) == 0 {
		return append(out, up+"1 handle 1 matchall "+redirect)
	}
	// Received packets are shaped before the rules see them, so the mark of
	// their connection is looked up here.
	out = append(out, up+fmt.Sprintf("1 handle 1 matchall action ctinfo cpmark %#x continue", model.BandwidthMask))
	for _, p := range first {
		out = append(out, up+fmt.Sprintf("2 handle %#x/%#x fw action skbedit priority %s mark 0 pipe %s", p.Mark, model.BandwidthMask, p.Class, redirect))
	}
	return append(out, up+"3 handle 1 matchall action skbedit mark 0 pipe "+redirect)
}

func remove(ctx context.Context, name string) {
	// Each may be gone already, such as with a closed PPPoE connection.
	_ = run(ctx, "tc qdisc del dev "+name+" ingress")
	_ = run(ctx, "tc qdisc del dev "+name+" root")
	_ = run(ctx, "ip link del "+helper(name))
}

// Follow brings the machine in line with c. It is called often, and does
// nothing while nothing changed. A PPPoE connection gets a new interface each
// time it connects.
func (s *Shaper) Follow(ctx context.Context, c model.Config) {
	if s.done == nil {
		s.done = map[string]string{}
		// Look for what an earlier run of the service left.
		left, _ := filepath.Glob("/sys/class/net/" + helperPrefix + "*/ifalias")
		for _, f := range left {
			if b, err := os.ReadFile(f); err == nil && len(b) > 0 {
				s.done[strings.TrimSpace(string(b))] = "unknown"
			}
		}
	}
	wanted, first := map[string]bool{}, render.PrioritizedBandwidths(c)
	for _, w := range render.ActiveShaping(c) {
		wanted[w.Interface] = true
		dev, err := net.InterfaceByName(w.Interface)
		if err != nil {
			continue // not connected
		}
		cmds := commands(w, first)
		state := fmt.Sprint(dev.Index, cmds)
		if s.done[w.Interface] == state {
			continue
		}
		h := helper(w.Interface)
		var errs []error
		if _, err := net.InterfaceByName(h); err != nil {
			errs = append(errs, run(ctx, "ip link add "+h+" type ifb"), run(ctx, "ip link set "+h+" alias "+w.Interface))
		}
		_ = run(ctx, "tc qdisc del dev "+w.Interface+" ingress") // filters of before, if there are any
		for _, cmd := range cmds {
			errs = append(errs, run(ctx, cmd))
		}
		if err := errors.Join(errs...); err != nil {
			// Half a setup could stop traffic. No shaping is better.
			remove(ctx, w.Interface)
			if s.done[w.Interface] != "failed "+state {
				slog.Error("traffic shaping failed, the connection works without it", "interface", w.Interface, "error", err)
			}
			s.done[w.Interface] = "failed " + state
			continue
		}
		s.done[w.Interface] = state
		slog.Info("traffic shaping is on", "interface", w.Interface, "download", w.DownloadMbit, "upload", w.UploadMbit)
	}
	for name := range s.done {
		if !wanted[name] {
			remove(ctx, name)
			delete(s.done, name)
			slog.Info("traffic shaping is off", "interface", name)
		}
	}
}

// Failed says whether shaping of name could not be put in force.
func (s *Shaper) Failed(name string) bool { return strings.HasPrefix(s.done[name], "failed ") }
