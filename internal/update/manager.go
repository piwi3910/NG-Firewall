package update

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/piwi3910/NG-Firewall/internal/api"
	"github.com/piwi3910/NG-Firewall/internal/events"
	"github.com/piwi3910/NG-Firewall/internal/model"
	"github.com/piwi3910/NG-Firewall/internal/store"
)

const (
	defaultURL = "https://github.com/piwi3910/NG-Firewall/releases/download/channels/versions.json"
	checkEvery = 24 * time.Hour
	unit       = "ngfw-update.service"
)

var (
	// ErrBusy is returned while an update is being installed.
	ErrBusy = errors.New("the firewall is busy with an update or its drives. Try again later")
	// ErrUnsupported is returned on a machine that was not set up for it.
	ErrUnsupported = errors.New("this firewall was not installed from the NG Firewall image, so it cannot update itself")
)

// Manager offers updates in the control service. The work itself happens in
// another program, because this one stops in between.
type Manager struct {
	client *http.Client
	keys   func() ([]ed25519.PublicKey, error)
	system string // the running one, a or b, or empty if updates do not work

	mu         sync.Mutex
	url        string
	check      bool
	checked    time.Time
	checkError string
	channel    api.UpdatesChannel
	checkAt    clock
	installAt  clock
	automatic  api.UpdatesAutomatic
	online     *found
	held       *found // has security fixes, but the channel leaves it out
	uploaded   *Manifest
	download   *Job // while downloading, or when that failed
	announced  time.Time
	drives     driveNotes
	wake       chan struct{}

	// MayRestart says whether nothing speaks against a restart into a version.
	MayRestart func(version string) bool
	// Unconfirmed says whether a commit waits to be confirmed. The control
	// service undoes it when it starts again.
	Unconfirmed func() bool
	// Only Run uses these.
	auto       automatic
	unattended bool // a step that act began, whose end nobody knows yet
}

// NewManager finds out whether this machine can update itself.
func NewManager(services bool) *Manager {
	m := &Manager{wake: make(chan struct{}, 1), keys: func() ([]ed25519.PublicKey, error) { return Keys(KeyDir) }, MayRestart: func(string) bool { return true }, Unconfirmed: func() bool { return false }, client: &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 30 * time.Second, TLSHandshakeTimeout: 15 * time.Second,
	}}}
	if _, err := os.Stat(filepath.Join(grubDir, "grub.cfg")); err != nil || !services {
		return m
	}
	// On a small disk there is only one.
	if r, err := findRoot(); err == nil && len(r.Systems) == 2 {
		m.system = r.system
	}
	return m
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	var u api.Updates
	if c.Updates != nil {
		u = *c.Updates
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	address := model.Str(u.Url)
	if address == "" {
		address = defaultURL
	}
	channel := api.UpdatesChannelReleases
	if u.Channel != nil && *u.Channel != "" {
		channel = *u.Channel
	}
	if address != m.url || channel != m.channel {
		m.url, m.channel, m.online, m.held, m.checked, m.checkError = address, channel, nil, nil, time.Time{}, ""
	}
	m.check, m.automatic = !model.Bool(u.Disabled), ""
	if u.Automatic != nil {
		m.automatic = *u.Automatic
	}
	zone := model.Location(c)
	m.checkAt, m.installAt = newClock(u.CheckTime, u.CheckDays, zone), newClock(u.InstallTime, u.InstallDays, zone)
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Run looks for newer versions and tells how changes ended.
func (m *Manager) Run(ctx context.Context) {
	if m.system == "" {
		return
	}
	if x, err := m.readUploaded(); err == nil {
		m.mu.Lock()
		m.uploaded = &x
		m.mu.Unlock()
	}
	_ = store.ReadJSON(filepath.Join(Dir, "announced.json"), &m.announced)
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		m.announce()
		m.watchDrives()
		if m.due(time.Now()) {
			m.Check(ctx)
		}
		m.watch()
		m.act(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wake:
		}
	}
}

func (m *Manager) announce() {
	s, err := readState()
	if err != nil || s.Last == nil || !s.Last.Time.After(m.announced) {
		return
	}
	m.announced = s.Last.Time
	if err := store.WriteJSON(filepath.Join(Dir, "announced.json"), m.announced); err != nil {
		slog.Error("remembering what was announced", "error", err)
	}
	if s.Last.Mirror {
		if s.Last.Undone {
			events.Publish("storage-mirror-undone", "drives", "The firewall did not start from the new drive, so it runs from the first one again. "+s.Last.Reason)
		}
		return
	}
	if s.Last.Undone {
		events.Publish("update-undone", s.Last.Version, fmt.Sprintf("Version %s did not work, so version %s is back. %s", s.Last.Version, s.Last.From, s.Last.Reason))
	} else if s.Last.Live {
		events.Publish("update-done", s.Last.Version, fmt.Sprintf("Version %s works and replaces version %s, without a restart", s.Last.Version, s.Last.From))
	} else {
		events.Publish("update-done", s.Last.Version, fmt.Sprintf("Version %s works and replaces version %s", s.Last.Version, s.Last.From))
	}
}

func (m *Manager) get(ctx context.Context, address string) (*http.Response, error) {
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	a, err := m.client.Do(q)
	var where *url.Error
	if errors.As(err, &where) {
		err = where.Err // the address is known
	}
	if err != nil {
		return nil, err
	}
	if a.StatusCode != http.StatusOK {
		_ = a.Body.Close()
		if a.StatusCode == http.StatusNotFound {
			return nil, errors.New("no version was published there")
		}
		return nil, fmt.Errorf("the server answered %s", a.Status)
	}
	return a, nil
}

// Check looks for a newer version. The start of each file tells enough.
func (m *Manager) Check(ctx context.Context) {
	m.mu.Lock()
	url, channel, before, heldBefore := m.url, m.channel, m.online, m.held
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var online, held *found
	s, err := readState()
	if err == nil {
		online, held, err = m.look(ctx, url, channel, s.version(m.system))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.url != url || m.channel != channel {
		return
	}
	m.checked, m.checkError = time.Now(), ""
	if err != nil {
		m.checkError = err.Error()
		return
	}
	m.online, m.held = online, held
	fresh := func(x, before *found) bool {
		return x != nil && (before == nil || before.Version != x.Version) && m.newest(x.Manifest)
	}
	if fresh(online, before) {
		text := "Version " + online.Version + " of NG Firewall is available"
		if online.secures {
			text += ", with security fixes"
		}
		go events.Publish("update-available", online.Version, text)
	}
	if fresh(held, heldBefore) {
		go events.Publish("update-held", held.Version, "Version "+held.Version+" of NG Firewall has security fixes, but the channel "+string(channel)+" leaves it out")
	}
}

// newest says whether no system on the disk is as new as x.
func (m *Manager) newest(x Manifest) bool {
	s, err := readState()
	return err == nil && x.Architecture == runtime.GOARCH && !slices.ContainsFunc(s.Systems, func(y System) bool { return !newer(x.Version, y.Version) })
}

// Upload keeps an update for a later installation.
func (m *Manager) Upload(r io.Reader) (api.UpdateFile, error) {
	if m.busy() {
		return api.UpdateFile{}, ErrBusy
	}
	x, err := m.receive(r)
	if err != nil {
		return api.UpdateFile{}, err
	}
	return m.describe(x), nil
}

func (m *Manager) receive(r io.Reader) (Manifest, error) {
	var x Manifest
	if m.system == "" {
		return x, ErrUnsupported
	}
	keys, err := Keys(KeyDir)
	if err != nil {
		return x, err
	}
	f, err := os.CreateTemp(Dir, "receiving.*")
	if err != nil {
		return x, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	// Checked on the way to the disk, so a wrong file ends early.
	if x, err = Unpack(io.TeeReader(r, f), keys, "", nil); err != nil {
		return x, err
	}
	if x.Architecture != runtime.GOARCH {
		return x, fmt.Errorf("the update is for %s, but this firewall is %s", x.Architecture, runtime.GOARCH)
	}
	if err := f.Sync(); err != nil {
		return x, err
	}
	if m.busyUnit() {
		return x, ErrBusy
	}
	if err := os.Rename(f.Name(), filepath.Join(Dir, UpdateFile)); err != nil {
		return x, err
	}
	m.mu.Lock()
	m.uploaded = &x
	m.mu.Unlock()
	return x, nil
}

func (m *Manager) readUploaded() (Manifest, error) {
	keys, err := Keys(KeyDir)
	if err != nil {
		return Manifest{}, err
	}
	f, err := os.Open(filepath.Join(Dir, UpdateFile))
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	return ReadManifest(f, keys)
}

func (m *Manager) busyUnit() bool {
	out, _ := exec.Command("systemctl", "show", "-P", "ActiveState", unit).Output()
	s := strings.TrimSpace(string(out))
	return s == "active" || s == "activating" || s == "deactivating"
}

// Busy says whether an update is being downloaded or installed.
func (m *Manager) Busy() bool { return m.system != "" && m.busy() }

func (m *Manager) busy() bool {
	m.mu.Lock()
	downloading := m.download != nil && m.download.Error == ""
	m.mu.Unlock()
	return downloading || m.busyUnit()
}

// Install installs the uploaded update, or downloads one that is online first.
// With all, it also brings newer parts of Debian, for which it goes into the other
// system, even for the version that runs.
func (m *Manager) Install(source api.InstallUpdateJSONBodySource, restart, all bool) error {
	if m.system == "" {
		return ErrUnsupported
	}
	if m.Unconfirmed() {
		return errors.New("confirm the last commit first. The update would undo it")
	}
	args := []string{"install", fmt.Sprintf("-start=%v", restart), fmt.Sprintf("-all=%v", all)}
	if m.busy() {
		return ErrBusy
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var x *found
	switch source {
	case api.InstallUpdateJSONBodySourceOnline:
		x = m.online
	case api.InstallUpdateJSONBodySourceHeld:
		x = m.held
	default:
		if m.uploaded == nil {
			return errors.New("the file of the update is not there any more. Upload it again")
		}
		m.download = nil
		return m.work(args...)
	}
	if x == nil || !m.newest(x.Manifest) {
		return errors.New("there is no newer version online")
	}
	if m.uploaded != nil && m.uploaded.Version == x.Version {
		m.download = nil
		return m.work(args...)
	}
	m.download = &Job{Step: StepDownload}
	_ = os.Remove(jobFile)
	go func() {
		err := m.fetch(x)
		m.mu.Lock()
		defer m.mu.Unlock()
		if err == nil {
			m.download = nil
			err = m.work(args...)
		}
		if err != nil {
			slog.Error("the update could not be downloaded", "error", err)
			m.download = &Job{Step: StepDownload, Error: err.Error()}
		}
	}()
	return nil
}

type counting struct {
	r    io.Reader
	done func(int)
}

func (c counting) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.done(n)
	return n, err
}

func (m *Manager) fetch(x *found) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	// A connection that hangs ends, a slow one does not.
	idle := time.AfterFunc(2*time.Minute, cancel)
	defer idle.Stop()
	a, err := m.get(ctx, x.url)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	var got int64
	size := x.Size()
	body := counting{io.LimitReader(a.Body, MaxSize+maxManifest), func(n int) {
		idle.Reset(2 * time.Minute)
		got += int64(n)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.download != nil {
			m.download.Percent = int(min(got*100/max(size, 1), 100))
		}
	}}
	y, err := m.receive(body)
	if err == nil && y.Version != x.Version {
		err = fmt.Errorf("the server sent version %s instead of %s", y.Version, x.Version)
	}
	return err
}

// Start restarts the machine into another system.
func (m *Manager) Start(name string) error {
	if m.system == "" {
		return ErrUnsupported
	}
	if m.busy() {
		return ErrBusy
	}
	s, err := readState()
	if err != nil {
		return err
	}
	switch {
	case s.find(name) == nil:
		return errors.New("there is no such system on this firewall")
	case name == m.system:
		return errors.New("this version runs already")
	case s.Trial != nil || s.Live != nil:
		return errors.New("the running version has not proven itself yet. Try again in a few minutes")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.download = nil
	return m.work("start", name)
}

// work runs the program that does the work as a unit of its own. Traffic comes
// first, so it only gets what is left of the processor and the disk.
func (m *Manager) work(args ...string) error {
	_ = os.Remove(jobFile)
	_ = os.Remove(drivesFile)
	if err := os.MkdirAll(filepath.Dir(logFile), 0o750); err != nil {
		return err
	}
	_, err := run("systemd-run", append([]string{"--quiet", "--collect", "--unit=" + unit, "--description=NG Firewall update",
		"-p", "PrivateMounts=yes", "-p", "Nice=10", "-p", "CPUWeight=20", "-p", "IOSchedulingClass=idle",
		"-p", "StandardOutput=append:" + logFile, "-p", "StandardError=append:" + logFile, Command}, args...)...)
	return err
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (m *Manager) describe(x Manifest) api.UpdateFile {
	out := api.UpdateFile{Version: x.Version, Built: x.Built, Size: x.Size(), Newer: m.newest(x)}
	out.Notes, out.Restart = optional(x.Notes), optional(x.Restart())
	if x.Security() {
		out.Security = model.Ptr(true)
	}
	return out
}

func (m *Manager) describeFound(x *found) *api.UpdateFile {
	if x == nil {
		return nil
	}
	out := m.describe(x.Manifest)
	if x.secures {
		out.Security = model.Ptr(true)
	}
	return &out
}

// Status is what to show.
func (m *Manager) Status() api.UpdateStatus {
	out := api.UpdateStatus{Supported: m.system != "", Systems: []api.InstalledSystem{}}
	if m.system == "" {
		return out
	}
	s, err := readState()
	if err != nil {
		slog.Error("the list of systems is unreadable", "error", err)
	}
	for _, x := range s.Systems {
		st := api.InstalledSystemStateReady
		switch {
		case x.Name == m.system && (s.Trial != nil || s.Live != nil):
			st = api.InstalledSystemStateTrial
		case x.Name == m.system:
			st = api.InstalledSystemStateRunning
		case x.Failed:
			st = api.InstalledSystemStateFailed
		case x.Started:
			st = api.InstalledSystemStatePrevious
		}
		out.Systems = append(out.Systems, api.InstalledSystem{Name: x.Name, Version: x.Version, Installed: x.Installed, State: st, Reason: optional(x.Reason)})
	}
	if x := s.find(m.system); x != nil && len(x.Waiting) > 0 {
		out.Waiting = &struct {
			Packages []string  `json:"packages"`
			Since    time.Time `json:"since"`
		}{x.Waiting, x.Since}
	}
	slices.SortStableFunc(out.Systems, func(a, b api.InstalledSystem) int { return b.Installed.Compare(a.Installed) })
	if l := s.Last; l != nil && !l.Mirror {
		out.Last = &struct {
			From    string    `json:"from"`
			Live    *bool     `json:"live,omitempty"`
			Reason  *string   `json:"reason,omitempty"`
			Time    time.Time `json:"time"`
			Undone  bool      `json:"undone"`
			Version string    `json:"version"`
		}{From: l.From, Time: l.Time, Undone: l.Undone, Version: l.Version}
		out.Last.Reason = optional(l.Reason)
		if l.Live {
			out.Last.Live = &l.Live
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	j := readJob(jobFile)
	if m.download != nil {
		j = *m.download
	}
	if j.Step != "" {
		out.Job = &struct {
			Error   *string                 `json:"error,omitempty"`
			Percent int                     `json:"percent"`
			Step    api.UpdateStatusJobStep `json:"step"`
		}{Percent: j.Percent, Step: api.UpdateStatusJobStep(j.Step)}
		if j.Error != "" {
			out.Job.Error = &j.Error
		}
	}
	if m.uploaded != nil {
		out.Uploaded = model.Ptr(m.describe(*m.uploaded))
	}
	out.Online, out.Held = m.describeFound(m.online), m.describeFound(m.held)
	if m.check {
		if _, next := m.checkAt.around(time.Now()); !next.IsZero() {
			out.NextCheck = &next
		}
		if _, next := m.installAt.around(time.Now()); m.automatic != "" && !next.IsZero() {
			out.NextInstall = &next
		}
	}
	if !m.checked.IsZero() {
		out.Checked = &m.checked
	}
	if m.checkError != "" {
		out.CheckError = &m.checkError
	}
	return out
}
