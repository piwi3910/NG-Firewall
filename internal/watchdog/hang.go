package watchdog

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	software = "Software Watchdog" // what the kernel calls its own, which works anywhere
	// After this many starts that followed a hang or a power cut, within window,
	// the next hang does not restart the machine, so that it does not go on forever.
	tooMany = 3
	window  = time.Hour
)

// Settings is the file that the service reads.
type Settings struct {
	Seconds int `json:"seconds"`
}

// report is what the service tells.
type report struct {
	State    api.HangStatusState `json:"state"`
	Message  string              `json:"message,omitempty"`
	Device   string              `json:"device,omitempty"`
	Hardware bool                `json:"hardware,omitempty"`
	Time     time.Time           `json:"time"`
	Last     *start              `json:"last,omitempty"`
}

// start is a start of the machine that nobody asked for.
type start struct {
	Time   time.Time `json:"time"`
	Reason string    `json:"reason,omitempty"`
}

// past is what has to outlive the machine.
type past struct {
	Boot     string  `json:"boot"`             // the start that the rest is about
	Watching bool    `json:"watching"`         // false after an orderly end
	Reason   string  `json:"reason,omitempty"` // what was wrong when the service restarted the machine
	Starts   []start `json:"starts,omitempty"`
}

// begin takes note of a start, and tells until when not to watch.
func (p *past) begin(boot string, now time.Time) (pause time.Time) {
	if p.Boot != boot && p.Watching {
		p.Starts = append(p.Starts, start{now, p.Reason})
		if n := len(p.Starts) - 20; n > 0 {
			p.Starts = p.Starts[n:]
		}
	}
	if p.Boot != boot {
		p.Reason = ""
	}
	p.Boot, p.Watching = boot, false
	if n := len(p.Starts); n >= tooMany && now.Sub(p.Starts[n-tooMany].Time) < window {
		return p.Starts[n-1].Time.Add(window)
	}
	return time.Time{}
}

// pastFile is in the directory of the service, which each of the two systems has.
const pastFile = "watchdog.json"

// Rest makes a copy of the running system in root take its first start for what it
// is. The copy was made while the watchdog watched, so it would count as a hang.
func Rest(root string) error {
	file := filepath.Join(root, "var/lib/kvguard-watchdog", pastFile)
	var p past
	err := store.ReadJSON(file, &p)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !p.Watching {
		return nil
	}
	if err != nil {
		p = past{} // the service cannot read it either
	}
	p.Watching, p.Reason = false, ""
	return store.WriteJSON(file, p)
}

// dog is a watchdog of the kernel. The machine starts again when nobody writes to
// it for a while.
type dog struct {
	name, identity string
	f              *os.File
}

func read(path string) string {
	b, _ := os.ReadFile(path)
	return strings.TrimSpace(string(b))
}

// kennel lists the watchdogs, those in hardware first.
func kennel(sys string) []dog {
	var hard, soft []dog
	dirs, _ := filepath.Glob(filepath.Join(sys, "watchdog*"))
	for _, d := range dirs {
		x := dog{name: filepath.Base(d), identity: read(filepath.Join(d, "identity"))}
		if x.identity == software {
			soft = append(soft, x)
		} else {
			hard = append(hard, x)
		}
	}
	return append(hard, soft...)
}

// open starts the best watchdog there is.
func open(seconds int) (*dog, error) {
	const sys = "/sys/class/watchdog"
	all := kennel(sys)
	if len(all) == 0 {
		if out, err := exec.Command("modprobe", "softdog").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("this machine has no watchdog, and the one of Linux does not load: %s", strings.TrimSpace(string(out)))
		}
		for range 20 {
			if all = kennel(sys); len(all) > 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	err := errors.New("this machine has no watchdog")
	for _, d := range all {
		// Opening it starts it.
		f, e := os.OpenFile(filepath.Join("/dev", d.name), os.O_WRONLY, 0)
		if e != nil {
			err = fmt.Errorf("the watchdog %s cannot be used: %w", d.identity, e)
			continue
		}
		d.f = f
		if e := unix.IoctlSetPointerInt(int(f.Fd()), unix.WDIOC_SETTIMEOUT, seconds); e != nil {
			// Some only know shorter times. They are fed often enough for that.
			slog.Warn("the watchdog keeps its own time", "watchdog", d.identity, "error", e)
		}
		return &d, d.feed()
	}
	return nil, err
}

func (d *dog) feed() error {
	_, err := d.f.WriteString("\n")
	return err
}

// timeout is how long the watchdog really waits.
func (d *dog) timeout() time.Duration {
	n, err := unix.IoctlGetInt(int(d.f.Fd()), unix.WDIOC_GETTIMEOUT)
	if err != nil || n < 1 {
		return 10 * time.Second
	}
	return time.Duration(n) * time.Second
}

// stop ends it in an orderly way.
func (d *dog) stop() error {
	_, err := d.f.WriteString("V")
	return errors.Join(err, d.f.Close())
}

// probe is something that always works within seconds on a machine that does not
// hang.
type probe struct {
	what string
	try  func(ctx context.Context) error
}

// vigil tells since when a machine hangs.
type vigil struct {
	probes []probe
	limit  time.Duration // for one look
	busy   map[string]chan error
	began  map[string]time.Time
	bad    map[string]time.Time
}

// look starts every probe, except those that still hang since an earlier look,
// and returns what has been wrong for longest.
func (v *vigil) look(ctx context.Context, now time.Time) (what string, since time.Time) {
	for _, p := range v.probes {
		if v.busy[p.what] != nil {
			continue
		}
		done := make(chan error, 1)
		v.busy[p.what], v.began[p.what] = done, now
		go func() {
			ctx, cancel := context.WithTimeout(ctx, v.limit)
			defer cancel()
			done <- p.try(ctx)
		}()
	}
	// A probe that is stuck in the kernel does not listen to its context.
	over := time.NewTimer(v.limit + time.Second)
	defer over.Stop()
	late := false
	for _, p := range v.probes {
		var err error
		ended := true
		if late {
			select {
			case err = <-v.busy[p.what]:
			default:
				ended = false
			}
		} else {
			select {
			case err = <-v.busy[p.what]:
			case <-over.C:
				late, ended = true, false
			}
		}
		if ended {
			v.busy[p.what] = nil
		}
		if ended && err == nil {
			delete(v.bad, p.what)
			continue
		}
		if _, ok := v.bad[p.what]; !ok {
			v.bad[p.what] = v.began[p.what]
			slog.Warn("something hangs", "what", p.what, "error", err)
		}
		if t := v.bad[p.what]; since.IsZero() || t.Before(since) {
			what, since = p.what, t
		}
	}
	return what, since
}

// writes checks that the disk takes something. A full one is not a hang.
func writes(file string) func(context.Context) error {
	return func(context.Context) error {
		f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err == nil {
			_, err = f.WriteString(time.Now().Format(time.RFC3339))
			err = errors.Join(err, f.Sync(), f.Close())
		}
		if errors.Is(err, unix.EIO) || errors.Is(err, unix.EROFS) {
			return err
		}
		return nil
	}
}

// starts checks that a program starts, and that systemd answers it.
func starts(ctx context.Context) error {
	err := exec.CommandContext(ctx, "systemctl", "show", "--property=Version").Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, unix.ENOMEM) || errors.Is(err, unix.EAGAIN) {
		return err
	}
	return nil
}

// Hang is the service that keeps the watchdog of the machine quiet while it works.
type Hang struct {
	Settings string // file
	State    string // directory that outlives the machine
	Run      string // directory for the report
}

func (h Hang) tell(r report) {
	r.Time = time.Now()
	b, err := json.Marshal(r)
	if err == nil {
		err = store.Write(filepath.Join(h.Run, reportFile), b, 0o644)
	}
	if err != nil {
		slog.Error("the state is not known to others", "error", err)
	}
}

const reportFile = "status.json"

// trial reports whether an update proves itself with the software watchdog, which
// must stay as it is until then.
func trial() bool {
	if !strings.Contains(read("/proc/cmdline"), "ngfw.trial=") {
		return false
	}
	for _, d := range kennel("/sys/class/watchdog") {
		if d.identity == software && read(filepath.Join("/sys/class/watchdog", d.name, "state")) == "active" {
			return true
		}
	}
	return false
}

// Loop works until ctx ends, and then stops the watchdog.
func (h Hang) Loop(ctx context.Context) error {
	var s Settings
	if err := store.ReadJSON(h.Settings, &s); err != nil {
		return err
	}
	if s.Seconds < 30 {
		return fmt.Errorf("%d seconds are too short", s.Seconds)
	}
	file := filepath.Join(h.State, pastFile)
	var p past
	if err := store.ReadJSON(file, &p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("earlier starts are not known", "error", err)
		p = past{}
	}
	now := time.Now()
	boot := read("/proc/sys/kernel/random/boot_id")
	again := p.Boot == boot && p.Watching // this service itself stopped, not the machine
	until := p.begin(boot, now)
	save := func() error { return store.WriteJSON(file, p) }
	if err := save(); err != nil {
		slog.Error("this start is not remembered", "error", err)
	}
	var last *start
	if n := len(p.Starts); n > 0 {
		last = &p.Starts[n-1]
	}
	wait := func(why func() (report, bool)) bool {
		for {
			r, more := why()
			if !more {
				return true
			}
			r.Last = last
			h.tell(r)
			select {
			case <-ctx.Done():
				return false
			case <-time.After(5 * time.Second):
			}
		}
	}
	if !wait(func() (report, bool) {
		return report{State: api.HangStatusStatePaused, Message: "An update proves itself, with a watchdog of its own"}, trial()
	}) {
		return nil
	}
	if !again && !wait(func() (report, bool) {
		return report{State: api.HangStatusStatePaused, Message: fmt.Sprintf("The firewall started %d times in a short time without being asked. It goes on %s", tooMany, until.Format("at 15:04"))}, time.Now().Before(until)
	}) {
		return nil
	}

	d, err := open(s.Seconds)
	if err != nil {
		h.tell(report{State: api.HangStatusStateFault, Message: err.Error(), Last: last})
		<-ctx.Done()
		return nil
	}
	// A kernel that stops with a panic would otherwise stay there.
	restore := tune(map[string]string{"kernel/panic": "10", "kernel/softlockup_panic": "1"})
	p.Watching = true
	if err := save(); err != nil {
		slog.Error("a hang would not be counted", "error", err)
	}
	slog.Info("watching", "watchdog", d.identity, "timeout", d.timeout())
	hard := d.identity != software
	v := vigil{
		probes: []probe{{"the disk", writes(filepath.Join(h.State, "probe"))}, {"systemd", starts}},
		limit:  10 * time.Second,
		busy:   map[string]chan error{}, began: map[string]time.Time{}, bad: map[string]time.Time{},
	}
	every := min(d.timeout()/3, 10*time.Second)
	feed := time.NewTicker(every)
	defer feed.Stop()
	looks := make(chan string, 1)
	// Looking can take long itself, and must not keep the watchdog waiting.
	go func() {
		for {
			what, since := v.look(ctx, time.Now())
			r := report{State: api.HangStatusStateActive, Device: d.identity, Hardware: hard, Last: last}
			bad := ""
			if what != "" {
				r.Message = what + " does not answer"
				if time.Since(since) > time.Duration(s.Seconds)*time.Second {
					bad = fmt.Sprintf("%s did not answer for %d seconds", what, int(time.Since(since).Seconds()))
				}
			}
			select {
			case <-ctx.Done():
				return
			case looks <- bad:
			}
			go h.tell(r)
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			restore()
			p.Watching = false
			return errors.Join(d.stop(), save())
		case bad := <-looks:
			if bad != "" {
				slog.Error("the firewall hangs and restarts", "problem", bad)
				p.Reason = strings.ToUpper(bad[:1]) + bad[1:]
				force(save)
			}
		case <-feed.C:
			if err := d.feed(); err != nil {
				slog.Error("the watchdog does not listen", "error", err)
			}
		}
	}
}

// force restarts the machine at once. What hangs may not even let that happen, and then
// the watchdog does it, because nobody feeds it any more.
func force(save func() error) {
	limited := func(f func()) {
		done := make(chan struct{})
		go func() { f(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
	limited(func() { _ = save() })
	limited(unix.Sync)
	limited(func() {
		if err := unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART); err != nil {
			slog.Error("the machine does not restart by itself", "error", err)
		}
	})
	select {}
}

// tune changes settings of the kernel, and returns what puts them back.
func tune(want map[string]string) (restore func()) {
	old := map[string]string{}
	for k, w := range want {
		path := filepath.Join("/proc/sys", k)
		was := read(path)
		if was == "" || os.WriteFile(path, []byte(w), 0o644) != nil {
			continue // this kernel does not have it
		}
		old[path] = was
	}
	return func() {
		for path, was := range old {
			_ = os.WriteFile(path, []byte(was), 0o644)
		}
	}
}

// hangStatus reads what the service tells.
func hangStatus(dir string, on bool) api.HangStatus {
	if !on {
		return api.HangStatus{State: api.HangStatusStateOff}
	}
	var r report
	if err := store.ReadJSON(filepath.Join(dir, reportFile), &r); err != nil {
		return api.HangStatus{State: api.HangStatusStateStarting}
	}
	s := api.HangStatus{State: r.State}
	if r.State == api.HangStatusStateActive && time.Since(r.Time) > time.Minute {
		s.State, r.Message = api.HangStatusStateFault, "The service that feeds the watchdog does not answer"
	}
	if r.Message != "" {
		s.Message = &r.Message
	}
	if r.Device != "" {
		s.Device, s.Hardware = &r.Device, model.Ptr(r.Hardware)
	}
	if r.Last != nil {
		s.LastRestart, s.LastReason = model.Ptr(r.Last.Time), model.Ptr(cmp.Or(r.Last.Reason, "It stopped answering, or the power was cut"))
	}
	return s
}

func uptime() time.Duration {
	f := strings.Fields(read("/proc/uptime"))
	if len(f) == 0 {
		return 0
	}
	s, _ := strconv.ParseFloat(f[0], 64)
	return time.Duration(s * float64(time.Second))
}
