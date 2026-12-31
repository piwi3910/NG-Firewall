package update

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/model"
)

const (
	// window is how long after its set time work may still begin. Downloading
	// takes long on a slow line, and members of a cluster go one after the other.
	window = 3 * time.Hour
	// lookAgain is the pause after looking for a version failed at a set time.
	lookAgain = 10 * time.Minute
)

// clock is a time of day on some days.
type clock struct {
	at   string // such as 03:30, or empty for never
	days []string
	zone *time.Location
}

func newClock[T ~string](at *string, days *[]T, zone *time.Location) clock {
	c := clock{at: model.Str(at), zone: zone}
	for _, d := range model.List(days) {
		c.days = append(c.days, string(d))
	}
	return c
}

// around returns the last time that is not after now, and the next one.
func (c clock) around(now time.Time) (last, next time.Time) {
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
func (c clock) open(now time.Time) time.Time {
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
	stepRestart
	stepWait // for the other member, or for a commit to be confirmed
)

// situation is what the next step depends on.
type situation struct {
	restart    bool // not only install
	looked     bool // successfully, in this window
	failedAgo  time.Duration
	online     bool   // there is a newer version that is not installed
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
	case s.online && !s.installed:
		return stepInstall
	case s.online || s.ready == "" || !s.restart || s.restarted:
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
}

// Trial says whether the running version has not proven itself yet.
func (m *Manager) Trial() bool {
	if m.system == "" {
		return false
	}
	s, err := readState()
	return err == nil && s.Trial != nil
}

// due says whether to look for newer versions now.
func (m *Manager) due(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.check || m.url == "" || uptime() < 2*time.Minute {
		return false
	}
	ago := now.Sub(m.checked)
	if m.checkAt.at != "" {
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
			events.Publish("update-waiting", a.waiting, "Version "+a.waiting+" is installed, but the firewall did not restart into it at the set time, because the other member of the cluster was not ready or a commit was not confirmed")
		}
		*a = automatic{}
		return
	}
	if !a.began.Equal(began) {
		*a = automatic{began: began}
	}
	s, err := readState()
	if err != nil || s.Trial != nil || m.busy() {
		return
	}
	in := situation{restart: mode == api.UpdatesAutomaticRestart, installed: a.installed, restarted: a.restarted, ready: s.ready(m.system), mayRestart: m.MayRestart}
	m.mu.Lock()
	in.looked = m.checkError == "" && !m.checked.Before(began)
	if m.checkError != "" {
		in.failedAgo = now.Sub(m.checked)
	} else {
		in.failedAgo = lookAgain
	}
	in.online = m.online != nil && m.newest(m.online.Manifest)
	m.mu.Unlock()
	a.waiting = ""
	switch in.next() {
	case stepLook:
		m.Check(ctx)
	case stepInstall:
		a.installed = true
		m.unattended = true
		if err := m.Install(api.InstallUpdateJSONBodySourceOnline, false); err != nil {
			m.failed(err.Error())
		}
	case stepRestart:
		a.restarted = true
		m.unattended = true
		slog.Info("restarting into the new version at the set time", "version", in.ready)
		if err := m.Start(s.named(in.ready)); err != nil {
			m.failed(err.Error())
		}
	case stepWait:
		a.waiting = in.ready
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
	} else if s, err := readState(); err == nil && !restarts && s.ready(m.system) != "" {
		events.Publish("update-installed", s.ready(m.system), "Version "+s.ready(m.system)+" is installed. Restart into it when it suits you")
	}
}

func (m *Manager) failed(why string) {
	events.Publish("update-failed", "", "The update at the set time did not work, and nothing changed: "+why)
}

// ready returns a version that is installed, was never started, and is newer
// than the running one.
func (s *State) ready(running string) string {
	for _, x := range s.Systems {
		if x.Name != running && !x.Started && !x.Failed && newer(x.Version, s.version(running)) {
			return x.Version
		}
	}
	return ""
}

// named returns the system with a version.
func (s *State) named(version string) string {
	for _, x := range s.Systems {
		if x.Version == version {
			return x.Name
		}
	}
	return ""
}
