// Package offsite stores copies of the configuration outside the firewall.
package offsite

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	patience   = 2 * time.Minute // for one place
	firstRetry = time.Minute
	lastRetry  = time.Hour
	// failures in a row before it is worth a message. A server that restarts is not.
	failures = 3
	// Every day we look whether the newest copy is still there.
	lookAgain   = 24 * time.Hour
	defaultKeep = 30
)

// place is a folder somewhere else.
type place interface {
	put(ctx context.Context, name string, data []byte) error
	list(ctx context.Context) ([]string, error)
	remove(ctx context.Context, name string) error
	close()

	// Names can have folders in them for these, and for put and remove.
	get(ctx context.Context, name string, from, size int64) ([]byte, error)
	entries(ctx context.Context, folder string) ([]Entry, error)
	makeFolder(ctx context.Context, name string) error
}

type record struct {
	Settings string    `json:"settings"` // hash of what was used
	Version  int       `json:"version"`
	Time     time.Time `json:"time"`
	File     string    `json:"file"`
	Checked  time.Time `json:"checked"`
	Copies   int       `json:"copies"`
	HostKey  string    `json:"hostKey"`
	Server   string    `json:"server"` // that has HostKey

	Failures int    `json:"failures"`
	Error    string `json:"error"`
	retry    time.Time
}

type state struct {
	ID      string             `json:"id"`  // tells copies of two firewalls with one name apart
	Key     string             `json:"key"` // for SFTP, in PEM
	Records map[string]*record `json:"records"`

	// Microsoft gives a new token with each use. Here is the newest one of each token
	// in the configuration or a draft, by the hash of that one.
	Tokens map[string]newest `json:"tokens,omitempty"`

	// Servers has the key of the server of each place that Reach opened.
	Servers map[string]*record `json:"servers,omitempty"`
}

type newest struct {
	Token string    `json:"token"`
	Used  time.Time `json:"used"`
}

// Engine is what we need of the configuration engine.
type Engine interface {
	Running() (model.Config, api.Version)
	Backup(password string) (string, error)
	HiddenBackup(password string) (string, error)
}

// Manager stores copies.
type Manager struct {
	// Leads tells whether this member of a cluster does the work.
	Leads func() bool

	path    string
	engine  Engine
	publish func(kind, name, text string)

	work sync.Mutex // one copy at a time

	mu      sync.Mutex
	state   state
	signIns map[string]*signIn // by their ID
}

// New continues with what is in path.
func New(path string, e Engine) *Manager {
	m := &Manager{path: path, engine: e, Leads: func() bool { return true }, publish: events.Publish}
	_ = store.ReadJSON(path, &m.state) // missing on the first start
	if m.state.Records == nil {
		m.state.Records = map[string]*record{}
	}
	return m
}

// Renamed keeps what is known about a place when it gets another name.
func (m *Manager) Renamed(entries []model.Renamed) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if model.Move(m.state.Records, "backups", entries) {
		m.save()
	}
}

func (m *Manager) save() {
	if err := store.WriteJSON(m.path, m.state); err != nil {
		slog.Error("remembering the backups", "error", err)
	}
}

// identity makes what this firewall needs for itself. The caller holds mu.
func (m *Manager) identity() (ssh.Signer, error) {
	if m.state.ID == "" {
		m.state.ID = strings.ToLower(rand.Text()[:6])
		m.save()
	}
	if m.state.Key == "" {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		b, err := ssh.MarshalPrivateKey(k, "kvguard")
		if err != nil {
			return nil, err
		}
		m.state.Key = string(pem.EncodeToMemory(b))
		m.save()
	}
	return ssh.ParsePrivateKey([]byte(m.state.Key))
}

// hash tells whether the settings of a place are others. Its name does not matter.
func hash(p api.BackupPlace) string {
	p.Name = ""
	return hashNamed(p)
}

// hashNamed is what versions before uuids remembered.
func hashNamed(p api.BackupPlace) string {
	p.Keep, p.Uuid = nil, nil
	b, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func active(c model.Config) []api.BackupPlace {
	return slices.DeleteFunc(slices.Clone(model.List(c.Backups)), func(p api.BackupPlace) bool { return model.Bool(p.Disabled) })
}

// Run copies each new version until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		m.look(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Manager) look(ctx context.Context, now time.Time) {
	c, v := m.engine.Running()
	m.mu.Lock()
	forgot := false
	for n := range m.state.Records {
		if !slices.ContainsFunc(model.List(c.Backups), func(p api.BackupPlace) bool { return p.Name == n }) {
			delete(m.state.Records, n)
			forgot = true
		}
	}
	for _, p := range active(model.Effective(c)) {
		if r := m.state.Records[p.Name]; r != nil && r.Settings == hashNamed(p) {
			r.Settings, forgot = hash(p), true
		}
	}
	if forgot {
		m.save()
	}
	m.mu.Unlock()
	// A version that is not confirmed may be gone in a minute.
	if v.ConfirmBy != nil || !m.Leads() {
		return
	}
	for _, p := range active(model.Effective(c)) {
		if ctx.Err() != nil {
			return
		}
		if m.due(p, v.Version, now) {
			_, _ = m.copy(ctx, p, true)
		}
	}
}

func (m *Manager) due(p api.BackupPlace, version int, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.state.Records[p.Name]
	switch {
	case r == nil, r.Settings != hash(p):
		return true
	case now.Before(r.retry):
		return false
	}
	return r.Error != "" || r.Version != version || now.Sub(r.Checked) > lookAgain
}

// Copy stores the running configuration at p now. Its settings can be a draft.
func (m *Manager) Copy(ctx context.Context, p api.BackupPlace) (api.BackupPlaceStatus, error) {
	c, _ := m.engine.Running()
	i := slices.IndexFunc(model.List(model.Effective(c).Backups), func(q api.BackupPlace) bool { return q.Name == p.Name && hash(q) == hash(p) })
	r, err := m.copy(ctx, p, i >= 0)
	if err != nil {
		return api.BackupPlaceStatus{}, err
	}
	return m.status(p.Name, r), nil
}

// copy stores the running configuration at p, unless it is there. Without keep, p
// is a draft and only the key of its server is remembered.
func (m *Manager) copy(ctx context.Context, p api.BackupPlace, keep bool) (record, error) {
	m.work.Lock()
	defer m.work.Unlock()
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	m.mu.Lock()
	r := record{}
	if old := m.state.Records[p.Name]; old != nil {
		r = *old
	}
	m.mu.Unlock()
	if h := hash(p); r.Settings != h {
		r = record{Settings: h, HostKey: r.HostKey, Server: r.Server, Failures: r.Failures}
	}
	err := m.store(ctx, p, &r)
	now := time.Now()
	if ctx.Err() != nil && err != nil {
		err = errors.New("it took too long")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !keep {
		if err == nil && r.HostKey != "" {
			if old := m.state.Records[p.Name]; old != nil {
				old.HostKey, old.Server = r.HostKey, r.Server
			} else {
				m.state.Records[p.Name] = &record{HostKey: r.HostKey, Server: r.Server}
			}
			m.save()
		}
		return r, err
	}
	if err != nil {
		r.Error = err.Error()
		r.Failures++
		r.retry = now.Add(min(firstRetry<<min(r.Failures-1, 10), lastRetry))
		slog.Warn("no copy of the configuration", "place", p.Name, "error", err)
		if r.Failures == failures {
			m.publish("backup-failed", p.Name, fmt.Sprintf("The configuration could not be stored at %s: %v", p.Name, err))
		}
	} else {
		if r.Failures >= failures {
			m.publish("backup-over", p.Name, "The configuration is stored at "+p.Name+" again")
		}
		r.Error, r.Failures, r.retry, r.Checked = "", 0, time.Time{}, now
	}
	m.state.Records[p.Name] = &r
	m.save()
	return r, err
}

func (m *Manager) store(ctx context.Context, p api.BackupPlace, r *record) error {
	m.mu.Lock()
	signer, err := m.identity()
	id := m.state.ID
	m.mu.Unlock()
	if err != nil {
		return err
	}
	to, err := m.open(ctx, p, r, signer)
	if err != nil {
		return err
	}
	defer to.close()
	there, err := to.list(ctx)
	if err != nil {
		return fmt.Errorf("looking into the folder: %w", err)
	}
	c, v := m.engine.Running()
	if v.ConfirmBy != nil {
		return errors.New("the running configuration is not confirmed yet")
	}
	if r.Version != v.Version || !slices.Contains(there, r.File) {
		make := m.engine.Backup
		if p.Encrypt != nil && *p.Encrypt == api.BackupPlaceEncryptEverything {
			make = m.engine.HiddenBackup
		}
		text, err := make(model.Str(p.FilePassword))
		if err != nil {
			return err
		}
		if _, again := m.engine.Running(); again.Version != v.Version {
			return errors.New("the configuration changed meanwhile")
		}
		// The names sort by age.
		name := fmt.Sprintf("%s-%s-v%06d-%s.conf", c.System.Hostname, id, v.Version, v.Time.UTC().Format("20060102T150405Z"))
		if err := to.put(ctx, name, []byte(text)); err != nil {
			return fmt.Errorf("writing the copy: %w", err)
		}
		if there, err = to.list(ctx); err != nil {
			return fmt.Errorf("looking into the folder: %w", err)
		}
		if !slices.Contains(there, name) {
			return errors.New("the copy was written, but it is not in the folder")
		}
		r.File, r.Version, r.Time = name, v.Version, time.Now()
	}
	limit := defaultKeep
	if p.Keep != nil {
		limit = *p.Keep
	}
	// The one that is needed now can have a lower number after a new start of the
	// history, so it never goes.
	own := ours(there, id)
	r.Copies = len(own)
	for _, n := range own {
		if r.Copies <= limit {
			break
		}
		if n == r.File {
			continue
		}
		if err := to.remove(ctx, n); err != nil {
			return fmt.Errorf("removing an old copy: %w", err)
		}
		r.Copies--
	}
	return nil
}

var fileRE = regexp.MustCompile(`^[A-Za-z0-9_-]+-([a-z2-7]{6})-v([0-9]{6,})-([0-9]{8}T[0-9]{6}Z)\.conf$`)

// ours returns the copies of the firewall id, the oldest first.
func ours(names []string, id string) []string {
	at := map[string][2]string{}
	for _, n := range names {
		if f := fileRE.FindStringSubmatch(n); f != nil && f[1] == id {
			at[n] = [2]string{f[3], f[2]}
		}
	}
	return slices.SortedFunc(maps.Keys(at), func(a, b string) int {
		va, _ := strconv.Atoi(at[a][1])
		vb, _ := strconv.Atoi(at[b][1])
		return cmp.Or(strings.Compare(at[a][0], at[b][0]), va-vb)
	})
}

// ForgetKey lets the server of a place show another key once.
func (m *Manager) ForgetKey(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.state.Records[name]
	if r == nil {
		return false
	}
	r.HostKey, r.Server, r.retry = "", "", time.Time{}
	m.save()
	return true
}

func (m *Manager) status(name string, r record) api.BackupPlaceStatus {
	_, v := m.engine.Running()
	s := api.BackupPlaceStatus{Name: name, Current: r.File != "" && r.Version == v.Version && r.Error == ""}
	if r.File != "" {
		s.Version, s.Time, s.File, s.Copies = &r.Version, &r.Time, &r.File, &r.Copies
	}
	if !r.Checked.IsZero() {
		s.Checked = &r.Checked
	}
	if r.HostKey != "" {
		s.HostKey = &r.HostKey
	}
	if r.Error != "" {
		s.Error = &r.Error
	}
	return s
}

// Status describes the places in the order of the configuration.
func (m *Manager) Status() (api.BackupsStatus, error) {
	c, _ := m.engine.Running()
	out := api.BackupsStatus{Places: []api.BackupPlaceStatus{}}
	m.mu.Lock()
	k, err := m.identity()
	records := map[string]record{}
	for n, r := range m.state.Records {
		records[n] = *r
	}
	m.mu.Unlock()
	if err != nil {
		return out, err
	}
	out.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey()))) + " kvguard"
	for _, p := range active(c) {
		out.Places = append(out.Places, m.status(p.Name, records[p.Name]))
	}
	return out, nil
}
