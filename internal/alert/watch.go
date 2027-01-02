package alert

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"os/exec"
	"slices"
	"strings"
	"syscall"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// roots replaces the certificate authorities of the system in tests.
var roots *x509.CertPool

const (
	// A state must last this many looks before it counts, so a port that
	// restarts or a service that is being replaced makes no noise.
	steady      = 3
	diskFull    = 90
	diskCleared = 85
)

// State is what the watcher looks at.
type State struct {
	Config  model.Config
	Version api.Version
	Fault   string
	Units   []string // services that must run
	Disks   []string // directories on the disks to watch
	Guarded []string // ports that BPDU guard shut down
}

type look struct {
	good  bool // last reported state
	count int  // looks in a row that differ from it
	fresh bool // never seen in use, so its first use is no news either
}

// Watcher compares each state with the one before and reports changes.
type Watcher struct {
	publish func(kind, name, text string)
	seen    map[string]*look
	version int
	fault   string
	up      func(name string) bool
	active  func(ctx context.Context, unit string) bool
	used    func(dir string) int
	disk    func(dir string) (id uint64, ok bool)
	guarded []string
}

// NewWatcher publishes what changes as events.
func NewWatcher() *Watcher {
	return &Watcher{publish: events.Publish, seen: map[string]*look{}, up: linkUp, active: unitActive, used: diskUsed, disk: diskOf}
}

func linkUp(name string) bool {
	i, err := net.InterfaceByName(name)
	return err == nil && i.Flags&net.FlagRunning != 0
}

func unitActive(ctx context.Context, unit string) bool {
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unit).Run() == nil
}

// diskUsed returns how full the disk with dir is, in percent.
func diskUsed(dir string) int {
	var s syscall.Statfs_t
	if syscall.Statfs(dir, &s) != nil || s.Blocks == 0 {
		return 0
	}
	used := s.Blocks - s.Bfree
	return int(used * 100 / (used + s.Bavail))
}

// diskOf identifies the file system with dir.
func diskOf(dir string) (uint64, bool) {
	var s syscall.Stat_t
	if syscall.Stat(dir, &s) != nil {
		return 0, false
	}
	return uint64(s.Dev), true
}

func (w *Watcher) check(kind, name string, good bool, bad, over string) {
	k := kind + " " + name
	l := w.seen[k]
	if l == nil {
		l = &look{good: good || kind != "link", fresh: !good && kind == "link"}
		w.seen[k] = l
	}
	if good == l.good {
		l.count = 0
		return
	}
	if l.count++; l.count < steady {
		return
	}
	l.good, l.count = good, 0
	if l.fresh {
		l.fresh = false
	} else if good {
		w.publish(kind+"-up", name, over)
	} else {
		w.publish(kind+"-down", name, bad)
	}
}

// Look takes one look at the firewall.
func (w *Watcher) Look(ctx context.Context, s State) {
	if w.version != 0 && s.Version.Version != w.version {
		text := fmt.Sprintf("Configuration version %d is running, by %s", s.Version.Version, s.Version.User)
		if c := model.Str(s.Version.Comment); c != "" {
			text += ": " + c
		}
		w.publish("commit", fmt.Sprint(s.Version.Version), text)
	}
	w.version = s.Version.Version
	if s.Fault != w.fault {
		if s.Fault != "" {
			first, _, _ := strings.Cut(s.Fault, "\n")
			w.publish("fault", "configuration", "The running configuration is not fully in force: "+first)
		} else {
			w.publish("fault-over", "configuration", "The running configuration is in force again")
		}
		w.fault = s.Fault
	}
	keep := map[string]bool{}
	for _, i := range s.Config.Interfaces {
		if i.Mobile != nil && model.Bool(i.Mobile.OnDemand) || model.InterfaceOff(s.Config, i.Name) {
			continue // down is normal, and internal/mobile tells about trouble
		}
		keep["link "+i.Name] = true
		what := "Interface " + i.Name
		if model.DialsUp(i.Type) {
			what = "Internet connection " + i.Name
		}
		if d := model.Str(i.Description); d != "" {
			what += " (" + d + ")"
		}
		w.check("link", i.Name, w.up(i.Name), what+" is down", what+" is up again")
	}
	for _, p := range s.Guarded {
		if !slices.Contains(w.guarded, p) {
			w.publish("link-guard-down", p, "BPDU guard shut down port "+p+", because another switch or bridge is connected there")
		}
	}
	for _, p := range w.guarded {
		if !slices.Contains(s.Guarded, p) {
			w.publish("link-guard-up", p, "Port "+p+" is in use again after BPDU guard had shut it down")
		}
	}
	w.guarded = s.Guarded
	for _, u := range s.Units {
		keep["service "+u] = true
		n := strings.TrimSuffix(u, ".service")
		w.check("service", u, w.active(ctx, u), "Service "+n+" does not run", "Service "+n+" runs again")
	}
	disks := map[uint64]bool{}
	for _, d := range s.Disks {
		if id, ok := w.disk(d); ok && disks[id] {
			continue // one message for each disk is enough
		} else if ok {
			disks[id] = true
		}
		k := "storage " + d
		keep[k] = true
		n := w.used(d)
		good := n < diskFull
		if l := w.seen[k]; l != nil && !l.good {
			good = n < diskCleared
		}
		w.check("storage", d, good, fmt.Sprintf("The disk with %s is %d%% full", d, n), fmt.Sprintf("The disk with %s has space again", d))
	}
	for k := range w.seen {
		if !keep[k] {
			delete(w.seen, k)
		}
	}
}
