package update

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

const (
	// window is how long after its set time work may still begin. Downloading
	// takes long on a slow line, and members of a cluster go one after the other.
	window = 3 * time.Hour
	// lookAgain is the pause after looking for a version failed at a set time.
	lookAgain = 10 * time.Minute
)

// clock is a time of day on some days, or a choice of time ranges.
type clock struct {
	at   string // such as 03:30, or empty for never
	days []string
	zone *time.Location

	during []string
	c      model.Config // has the time ranges
}

func (c clock) set() bool { return c.at != "" || len(c.during) > 0 }

func newClock[T ~string](at *string, days *[]T, zone *time.Location) clock {
	c := clock{at: model.Str(at), zone: zone}
	for _, d := range model.List(days) {
		c.days = append(c.days, string(d))
	}
	return c
}

// around returns the last time that is not after now, and the next one.
func (c clock) around(now time.Time) (last, next time.Time) {
	if len(c.during) > 0 {
		w, after := model.Around(c.c, c.during, now)
		return w.From, after.From
	}
	t, err := time.Parse("15:04", c.at)
	if err != nil {
		return last, next
	}
	now = now.In(c.zone)
	for d := -7; d <= 7; d++ {
		x := time.Date(now.Year(), now.Month(), now.Day()+d, t.Hour(), t.Minute(), 0, 0, c.zone)
		if len(c.days) > 0 && !slices.Contains(c.days, strings.ToLower(x.Weekday().String())) {
			continue
		}
		if x.After(now) {
			return last, x
		}
		last = x
	}
	return last, next
}

// open returns when the window began that now is in, or zero.
// In a time range that lasts for days, one begins every day.
func (c clock) open(now time.Time) time.Time {
	if len(c.during) > 0 {
		w, _ := model.Around(c.c, c.during, now)
		if !w.Within(now) {
			return time.Time{}
		}
		began := w.From
		for next := began; !next.After(now); next = next.AddDate(0, 0, 1) {
			began = next
		}
		return began
	}
	if last, _ := c.around(now); !last.IsZero() && now.Sub(last) < window {
		return last
	}
	return time.Time{}
}

// step is what to do next by itself.
type step int

const (
	stepNone step = iota
	stepLook
	stepInstall
	stepModule
	stepRest // newer parts of Debian for the running version
	stepRestart
	stepWait // for the other member, or for a commit to be confirmed
)

// situation is what the next step depends on.
type situation struct {
	restart    bool // not only install
	looked     bool // successfully, in this window
	failedAgo  time.Duration
	online     string // a newer version that is not installed
	module     string // one with a newer version that was not tried in this window
	rest       bool   // parts of Debian have waited long enough
	installed  bool   // it was tried in this window
	ready      string // the version that is installed and newer than the running one
	restarted  bool   // it was tried in this window
	mayRestart func(version string) bool
}

func (s situation) next() step {
	switch {
	case !s.looked && s.failedAgo < lookAgain:
		return stepNone
	case !s.looked:
		return stepLook
	case s.online != "" && !s.installed && !s.mayRestart(s.online):
		return stepWait
	case s.online != "" && !s.installed:
		return stepInstall
	case s.online == "" && s.module != "":
		return stepModule
	case s.online == "" && s.ready == "" && s.rest && !s.installed:
		return stepRest
	case s.online != "" || s.ready == "" || !s.restart || s.restarted:
		return stepNone
	case !s.mayRestart(s.ready):
		return stepWait
	}
	return stepRestart
}

// automatic remembers what happened in the window that began at.
type automatic struct {
	began                time.Time
	installed, restarted bool
	waiting              string
	modules              []string
}

// Trial says whether the running version has not proven itself yet.
func (m *Manager) Trial() bool {
	if m.system == "" {
		return false
	}
	s, err := readState()
	return err == nil && (s.Trial != nil || s.Live != nil)
}

// due says whether to look for newer versions now.
func (m *Manager) due(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.check || m.url == "" || uptime() < 2*time.Minute {
		return false
	}
	ago := now.Sub(m.checked)
	if m.checkAt.set() {
		began := m.checkAt.open(now)
		return !began.IsZero() && (m.checked.Before(began) || m.checkError != "" && ago > lookAgain)
	}
	return ago > checkEvery
}

// act does the next step of what an administrator lets the firewall do by itself.
func (m *Manager) act(ctx context.Context, now time.Time) {
	m.mu.Lock()
	mode, began, a := m.automatic, m.installAt.open(now), &m.auto
	ok := m.check && uptime() > 2*time.Minute
	m.mu.Unlock()
	if mode == "" || began.IsZero() || !ok {
		if a.waiting != "" {
			events.Publish("update-waiting", a.waiting, "Version "+a.waiting+" is not in use yet. The firewall left it at the set time, because the other member of the cluster was not ready or a commit was not confirmed")
		}
		*a = automatic{}
		return
	}
	if !a.began.Equal(began) {
		*a = automatic{began: began}
	}
	s, err := readState()
	if err != nil || s.Trial != nil || s.Live != nil || m.busy() {
		return
	}
	next := s.ready(m.system)
	in := situation{restart: mode == api.UpdatesAutomaticRestart, installed: a.installed, restarted: a.restarted, mayRestart: m.MayRestart}
	m.mu.Lock()
	in.looked = m.checkError == "" && !m.checked.Before(began)
	if m.checkError != "" {
		in.failedAgo = now.Sub(m.checked)
	} else {
		in.failedAgo = lookAgain
	}
	// One that did not work is not tried again by itself.
	if m.online != nil && m.newest(m.online.Manifest) && !(s.Last != nil && s.Last.Undone && s.Last.Version == m.online.Version) {
		in.online = m.online.Version
	}
	for name := range m.modules {
		x := m.newModule(name)
		if x != nil && !slices.Contains(a.modules, name) && !(s.Last != nil && s.Last.Undone && s.Last.Module == name && s.Last.Version == x.Version) {
			in.module = name
		}
	}
	m.mu.Unlock()
	debian := m.debian()
	in.rest = debian.due(now) && !s.debianFailed(m.system) || debian.Checked.IsZero() && in.restart && s.restDue(m.system, now)
	if next != nil {
		in.ready = next.Version
	}
	a.waiting = ""
	switch in.next() {
	case stepLook:
		m.Check(ctx)
	case stepInstall:
		a.installed = true
		m.unattended = true
		if err := m.Install(api.InstallUpdateJSONBodySourceOnline, "", false, false); err != nil {
			m.failed(err.Error())
		}
	case stepModule:
		a.modules = append(a.modules, in.module)
		m.unattended = true
		if err := m.Install(api.InstallUpdateJSONBodySourceModule, in.module, false, false); err != nil {
			m.failed(err.Error())
		}
	case stepRest:
		a.installed = true
		m.unattended = true
		source, all := api.InstallUpdateJSONBodySourceBaseOs, false
		if debian.Checked.IsZero() {
			source, all = api.InstallUpdateJSONBodySourceUploaded, true
		}
		if err := m.Install(source, "", false, all); err != nil {
			m.failed(err.Error())
		}
	case stepRestart:
		a.restarted = true
		m.unattended = true
		slog.Info("restarting into the new version at the set time", "version", in.ready)
		if err := m.Start(next.Name); err != nil {
			m.failed(err.Error())
		}
	case stepWait:
		a.waiting = cmp.Or(in.online, in.ready)
	}
}

// watch tells how work ended that nobody looked at.
func (m *Manager) watch() {
	if !m.unattended || m.busy() {
		return
	}
	m.unattended = false
	m.mu.Lock()
	j := readJob(jobFile)
	if m.download != nil {
		j = *m.download
	}
	restarts := m.automatic == api.UpdatesAutomaticRestart
	m.mu.Unlock()
	if j.Error != "" {
		m.failed(j.Error)
	} else if s, err := readState(); err == nil && !restarts && s.ready(m.system) != nil {
		x := s.ready(m.system)
		v := x.Version
		if len(x.Debian) > 0 && v == s.version(m.system) {
			events.Publish("update-installed", "base OS", "Newer parts of Debian are installed. Restart into them when it suits you")
			return
		}
		events.Publish("update-installed", v, "Version "+v+" is installed. Restart into it when it suits you")
	}
}

func (m *Manager) failed(why string) {
	events.Publish("update-failed", "", "The update at the set time did not work, and nothing changed: "+why)
}

// ready returns a system that is installed, was never started, and is not older
// than the running one.
func (s *State) ready(running string) *System {
	for i, x := range s.Systems {
		if x.Name != running && !x.Started && !x.Failed && !newer(s.version(running), x.Version) {
			return &s.Systems[i]
		}
	}
	return nil
}

// restAfter is how long parts of Debian wait before the firewall installs them by
// itself, if it may. Each time needs a restart, so security fixes gather for a week.
const (
	restAfter     = 30 * 24 * time.Hour
	securityAfter = 7 * 24 * time.Hour
)

func (d Debian) due(now time.Time) bool {
	after := restAfter
	if d.Security() {
		after = securityAfter
	}
	return len(d.Packages) > 0 && now.Sub(d.Since) > after
}

// debianFailed says whether the other system has parts of Debian that did not work.
func (s *State) debianFailed(running string) bool {
	x := s.find(other(running))
	return x != nil && x.Failed && len(x.Debian) > 0
}

func (s *State) restDue(running string, now time.Time) bool {
	x, y := s.find(running), s.find(other(running))
	return x != nil && len(x.Waiting) > 0 && now.Sub(x.Since) > restAfter && !(y != nil && y.Failed && y.Version == x.Version)
}
