package update

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

const (
	apiSocket = "/run/kvguard/api.sock"
	// steady is how long everything has to be in order.
	steady = 30 * time.Second
	// trialWord on the kernel command line says that this start is a trial.
	trialWord = "ngfw.trial="
	// ConfirmedDir has programs to run once a new system was found good.
	ConfirmedDir = "/usr/lib/kvguard/update-confirmed.d"
)

// Start restarts the machine into another system on the disk, on trial.
func Start(name string) error {
	r, s, err := ready()
	if err != nil {
		return err
	}
	switch {
	case s.find(name) == nil:
		return errors.New("there is no such system on the disk")
	case name == r.system:
		return errors.New("this version runs already")
	case r.Mirror != nil && r.Mirror.First != nil:
		return errors.New("the drives are still being mirrored. Try again later")
	}
	return startOnTrial(r, s, Trial{System: name, From: r.system}, Job{Step: StepRestart}.save, func() error {
		if err := saveConfig(r.system); err != nil {
			return fmt.Errorf("keeping a copy of the configuration: %w", err)
		}
		return errors.Join(writeMenu(r, s.Systems), grubEnv{envGood: r.system, envTrial: name}.save())
	})
}

// startOnTrial restarts the machine after prepare told the boot loader what to
// try.
func startOnTrial(r root, s State, t Trial, report, prepare func() error) (err error) {
	_ = report()
	time.Sleep(time.Second) // for the answer to whoever asked
	before, err := look(context.Background())
	if err != nil {
		return fmt.Errorf("asking the control service: %w", err)
	}
	// Traffic goes on without the control service. Nobody can change the
	// configuration after the copy.
	if _, err := run("systemctl", "stop", "kvguardd.service"); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			s.Trial = nil
			_, e := run("systemctl", "start", "kvguardd.service")
			err = errors.Join(err, s.save(), grubEnv{envGood: r.system}.save(), e)
		}
	}()
	t.Time, t.Before = time.Now(), before
	s.Trial = &t
	if err := s.save(); err != nil {
		return err
	}
	if err := prepare(); err != nil {
		return err
	}
	return restart()
}

// restart restarts the machine. The shutdown can end systemctl, which runs in
// the same unit as this program, before it has said that all went well. That is
// no fault: whoever takes the trial back then restarts into the old system.
func restart() error {
	_, err := run("systemctl", "reboot")
	if err == nil {
		return nil
	}
	var x *exec.ExitError
	if errors.As(err, &x) {
		if w, ok := x.Sys().(syscall.WaitStatus); ok && w.Signaled() {
			return nil
		}
	}
	// It ends with an error for every answer but "running".
	if out, _ := exec.Command("systemctl", "is-system-running").Output(); strings.TrimSpace(string(out)) == "stopping" {
		return nil
	}
	return err
}

func cmdlineTrial() (time.Duration, bool) {
	b, _ := os.ReadFile("/proc/cmdline")
	for _, w := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(w, trialWord); ok {
			n, err := strconv.Atoi(v)
			return time.Duration(n) * time.Second, err == nil && n > 0
		}
	}
	return 0, false
}

// Boot runs early at every start, before the configuration is used. It finds
// out what the boot loader did.
func Boot() error {
	r, err := findRoot()
	if err != nil {
		return err
	}
	env, err := readEnv()
	if err != nil {
		return err
	}
	s, err := readState()
	if err != nil {
		// Not knowing the names of the others must not keep this one down.
		slog.Error("the list of systems is unreadable", "error", err)
	}
	if s.Live != nil && s.Live.System == r.system {
		// The power went while this system was changed.
		if err := r.undoLive(&s, "It was interrupted", false); err != nil {
			slog.Error("the interrupted update is not undone", "error", err)
		}
	}
	if err := r.addVolumes(true); err != nil {
		slog.Error("new directories stay on the partition of the system", "error", err)
	}
	_, trial := cmdlineTrial()
	switch {
	case env[envTrial] == r.system && trial:
		return readable(r.system)
	case env[envTrial] == "" && env[envGood] == r.system && s.Trial == nil:
		return nil
	case env[envTrial] != "" && env[envTrial] != r.system:
		return undo(r, s, env)
	}
	// Somebody chose this system in the boot menu. The other one may not work,
	// so this one stays.
	slog.Warn("started a system that was chosen by hand", "system", r.system)
	s.Trial = nil
	if x := s.find(r.system); x != nil {
		x.Started, x.Failed = true, false
	}
	return errors.Join(readable(r.system), grubEnv{envGood: r.system}.save(), s.save(), writeMenu(r, s.Systems))
}

// readable makes sure that this version understands the configuration. If a
// newer version wrote it, the last one of this system comes back.
func readable(system string) error {
	back, err := readableAt("/", configDir, savedDir(system))
	if !back || err != nil {
		return err
	}
	return settle(configDir)
}

func readableAt(root, dir, saved string) (back bool, err error) {
	if err = understands(root, dir); err == nil {
		return false, nil
	}
	slog.Warn("this version cannot read the configuration", "error", err)
	if back, err = restoreFrom(saved, dir); back {
		slog.Warn("the newest configuration that it can read is back")
	}
	return back, err
}

// undo cleans up after a trial that did not end well.
func undo(r root, s State, env grubEnv) error {
	failed, from := env[envTrial], r.system
	last := Last{Version: s.version(failed), From: s.version(from), Undone: true, Time: time.Now()}
	switch {
	case env[envTried] != "1":
		last.Reason = "The boot loader did not start it"
	case s.Trial != nil && s.Trial.Problem != "":
		last.Reason = s.Trial.Problem
	default:
		last.Reason = "It stopped or hung before it was found good"
	}
	slog.Error("the new system did not work, this one is back", "failed", failed, "reason", last.Reason)
	if s.Trial != nil && s.Trial.System == failed {
		if _, err := restoreConfig(r.system); err != nil {
			return fmt.Errorf("putting the configuration back: %w", err)
		}
	}
	if x := s.find(failed); x != nil {
		x.Failed = true
	}
	last.Mirror = failed == mirrorEntry
	last.Debian = !last.Mirror && last.Version == last.From
	if last.Mirror {
		r.Next = ""
		if err := r.save(); err != nil {
			return err
		}
	}
	s.Trial, s.Last = nil, &last
	return errors.Join(s.save(), grubEnv{envGood: r.system}.save(), writeMenu(r, s.Systems))
}

// Before is what worked when the trial was started, and has to work again.
type Before struct {
	Interfaces []string `json:"interfaces"` // had an address
	Modules    []string `json:"modules"`    // were running
	Failed     []string `json:"failed"`     // units that did not work even then
	Fault      bool     `json:"fault"`      // the configuration was not fully in force
}

var overSocket = http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
	DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", apiSocket)
	},
}}

func ask(ctx context.Context, path string, v any) error {
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://kvguard/api/v1"+path, nil)
	if err != nil {
		return err
	}
	a, err := overSocket.Do(q)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	if a.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, a.Status)
	}
	return json.NewDecoder(a.Body).Decode(v)
}

// carriers are the kinds of interfaces that work without another site.
var carriers = []api.InterfaceType{api.InterfaceTypeEthernet, api.InterfaceTypeWifi, api.InterfaceTypeVlan, api.InterfaceTypeBridge, api.InterfaceTypeBond, api.InterfaceTypePppoe}

// look finds out what works now.
func look(ctx context.Context) (Before, error) {
	b := Before{}
	var c struct {
		Interfaces []struct {
			Name string            `json:"name"`
			Type api.InterfaceType `json:"type"`
		} `json:"interfaces"`
	}
	var status struct {
		Fault *string `json:"fault"`
	}
	var ifs []struct {
		Name      string   `json:"name"`
		Up        bool     `json:"up"`
		Addresses []string `json:"addresses"`
	}
	var mods []struct {
		Name  string `json:"name"`
		State string `json:"state"`
	}
	if err := errors.Join(ask(ctx, "/config/running", &c), ask(ctx, "/status", &status), ask(ctx, "/status/interfaces", &ifs), ask(ctx, "/status/modules", &mods)); err != nil {
		return b, err
	}
	b.Fault = status.Fault != nil
	for _, i := range ifs {
		usable := slices.ContainsFunc(i.Addresses, func(a string) bool {
			p, err := netip.ParsePrefix(a)
			return err == nil && !p.Addr().IsLinkLocalUnicast()
		})
		for _, x := range c.Interfaces {
			if x.Name == i.Name && slices.Contains(carriers, x.Type) && i.Up && usable {
				b.Interfaces = append(b.Interfaces, i.Name)
			}
		}
	}
	for _, m := range mods {
		if m.State == string(api.ModuleStateRunning) {
			b.Modules = append(b.Modules, m.Name)
		}
	}
	var err error
	b.Failed, err = failedUnits(ctx)
	return b, err
}

// watched says whether a unit matters for the health of the firewall. Modules
// report their own state. Programs that publish on a service of others end and
// start again for as long as that does not answer or refuses them, which says
// nothing about the system.
func watched(unit string) bool {
	switch unit {
	case "kvguard-platform.service", "kvguard-containers.service", "kvguard-trial.service", "kvguard-cloudflared.service", "kvguard-pangolin.service", "kvguard-ngrok.service":
		return false
	}
	return strings.HasPrefix(unit, "kvguard") || slices.Contains([]string{"systemd-networkd.service", "chrony.service", "frr.service", "ssh.service"}, unit)
}

func failedUnits(ctx context.Context) ([]string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "--all", "--plain", "--no-legend", "--type=service").Output()
	return brokenUnits(string(out)), err
}

func brokenUnits(list string) []string {
	var bad []string
	for l := range strings.Lines(list) {
		// UNIT LOAD ACTIVE SUB DESCRIPTION
		f := strings.Fields(l)
		if len(f) > 3 && watched(f[0]) && (f[2] == "failed" || f[3] == "auto-restart") {
			bad = append(bad, f[0])
		}
	}
	return bad
}

// compare says what worked before and does not now, or nothing.
func compare(before, now Before) string {
	missing := func(a, b []string) []string {
		return slices.DeleteFunc(slices.Clone(a), func(x string) bool { return slices.Contains(b, x) })
	}
	if now.Fault && !before.Fault {
		return "The configuration could not be applied"
	}
	if l := missing(before.Interfaces, now.Interfaces); len(l) > 0 {
		return "No connection or address on " + strings.Join(l, ", ")
	}
	if l := missing(now.Failed, before.Failed); len(l) > 0 {
		return "Services do not run: " + strings.Join(l, ", ")
	}
	if l := missing(before.Modules, now.Modules); len(l) > 0 {
		return "Modules do not run: " + strings.Join(l, ", ")
	}
	return ""
}

// overWeb is what a browser does. The certificate can be anybody's.
var overWeb = http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // only whether it answers

func health(ctx context.Context, before Before) string {
	now, err := look(ctx)
	if err != nil {
		return "The control service does not answer"
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://127.0.0.1/", nil)
	if err != nil {
		return err.Error()
	}
	a, err := overWeb.Do(q)
	if err != nil {
		return "The web interface does not answer"
	}
	_, _ = io.Copy(io.Discard, a.Body)
	_ = a.Body.Close()
	if a.StatusCode != http.StatusOK {
		return "The web interface answers " + a.Status
	}
	return compare(before, now)
}

func uptime() time.Duration {
	var t unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &t)
	return time.Duration(t.Nano())
}

// Judge decides about a system on trial. It returns once the system is good,
// and otherwise restarts the machine, which brings the old one back.
func Judge(ctx context.Context) error {
	limit, trial := cmdlineTrial()
	if !trial {
		return nil
	}
	r, err := findRoot()
	if err != nil {
		return giveUp(err.Error())
	}
	s, err := readState()
	if err != nil {
		return giveUp(err.Error())
	}
	if s.Trial == nil || s.Trial.System != r.system {
		return giveUp("Nobody asked for this trial")
	}
	// Leave time to restart in an orderly way before the watchdog does it.
	problem, err := prove(ctx, s.Trial.Before, limit*2/3)
	if err != nil {
		return nil //nolint:nilerr // the machine is being switched off
	}
	if problem != "" {
		return giveUp(problem)
	}
	return keep(r)
}

// prove waits until everything that worked before has worked again for a while.
// If that is not so when the machine has run for limit, it says what is wrong.
func prove(ctx context.Context, before Before, limit time.Duration) (problem string, err error) {
	var good time.Duration
	for {
		now := uptime()
		if p := health(ctx, before); p != "" {
			if p != problem {
				slog.Info("not good yet", "problem", p)
			}
			problem, good = p, 0
		} else if good == 0 {
			slog.Info("everything works")
			good = now
		} else if now-good >= steady {
			return "", nil
		}
		if now > limit {
			return cmp.Or(problem, "It took too long to start"), nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// keep makes the system on trial the one that always starts.
func keep(r root) error {
	s, err := readState()
	if err != nil {
		return err
	}
	last := Last{Version: s.version(r.system), From: s.version(s.Trial.From), Time: time.Now()}
	last.Mirror = s.Trial.Mirror
	last.Debian = !last.Mirror && last.Version == last.From
	if err := (grubEnv{envGood: r.system}).save(); err != nil {
		return giveUp("The boot loader could not be told: " + err.Error())
	}
	if s.Trial.Mirror && r.Mirror != nil && r.Mirror.First != nil {
		if err := r.Mirror.First.moveOver(); err != nil {
			return giveUp("The boot loader of the first drive could not be told: " + err.Error())
		}
		without := s.Trial.Without
		s.Systems = slices.DeleteFunc(s.Systems, func(x System) bool { return x.Name == without })
	}
	disarm()
	s.Trial, s.Last = nil, &last
	if x := s.find(r.system); x != nil {
		x.Started, x.Failed = true, false
	}
	err = errors.Join(s.save(), writeMenu(r, s.Systems))
	slog.Info("the new system is good and stays", "system", r.system)
	if e := signedLoader(); e != nil {
		slog.Error("the boot loader stays as it was, which Secure Boot may refuse", "error", e)
	}
	if _, e := os.Stat(ConfirmedDir); e == nil {
		_, e = run("run-parts", ConfirmedDir)
		err = errors.Join(err, e)
	}
	return err
}

func giveUp(problem string) error {
	slog.Error("the new system does not work, going back", "problem", problem)
	if s, err := readState(); err == nil && s.Trial != nil {
		s.Trial.Problem = problem
		_ = s.save()
	}
	unix.Sync()
	return errors.Join(errors.New(problem), restart())
}

// disarm stops the watchdog that the initramfs started for the trial.
func disarm() {
	dogs, _ := filepath.Glob("/sys/class/watchdog/watchdog*")
	for _, d := range dogs {
		b, _ := os.ReadFile(filepath.Join(d, "identity"))
		if strings.TrimSpace(string(b)) != "Software Watchdog" {
			continue
		}
		f, err := os.OpenFile(filepath.Join("/dev", filepath.Base(d)), os.O_WRONLY, 0)
		if err == nil {
			_, err = f.WriteString("V")
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			slog.Error("the watchdog of the trial does not stop", "error", err)
		}
	}
}
