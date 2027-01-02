// Package worker mounts the disks of storage profiles. Each profile has a goroutine of its
// own. Whatever touches files on a NAS runs in another process with a time limit, because
// a program that waits for a NAS can only be ended, not interrupted.
package worker

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

const (
	// often is how long it takes to see that a NAS is away or back.
	often = 15 * time.Second
	// stuck is when a step that does not end is worth telling about.
	stuck = 30 * time.Second
	// giveUp is how long, in seconds, a disk of a NAS that is away blocks what uses it.
	giveUp = 120
)

// Load reads what kvguardd wrote.
func Load(path string) (storage.Settings, error) {
	var s storage.Settings
	b, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// mounted is what has to be known about a mount after a restart of this program.
type mounted struct {
	Profile    string `json:"profile"`
	Generation int64  `json:"generation"`
	// Key has the settings it was made with, and Place where it is on the storage.
	Key   string `json:"key,omitempty"`
	Place string `json:"place,omitempty"`
}

// Daemon connects profiles.
type Daemon struct {
	dir, state, run string
	csi             *csiDriver

	mu      sync.Mutex
	workers map[string]*worker
	mounts  map[string]mounted // by directory
	last    int64
	wg      sync.WaitGroup
	name    string
}

// New creates a daemon that mounts below dir, and keeps what has to last in state. run is empty after a start of the machine.
func New(dir, state, run, driver string) *Daemon {
	d := &Daemon{dir: dir, state: state, run: run, workers: map[string]*worker{}, mounts: map[string]mounted{}}
	d.csi = newCSI(driver, run)
	if b, err := os.ReadFile(d.mountsFile()); err == nil {
		if err := json.Unmarshal(b, &d.mounts); err != nil {
			slog.Warn("the list of mounts cannot be read", "error", err)
		}
	}
	return d
}

func (d *Daemon) mountsFile() string { return filepath.Join(d.run, "mounts.json") }

// note remembers a mount, or forgets it when m is nil. A new one gets the next generation.
func (d *Daemon) note(path string, m *mounted) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if m == nil {
		if _, ok := d.mounts[path]; !ok {
			return 0
		}
		delete(d.mounts, path)
	} else {
		d.last = max(d.last+1, time.Now().UnixMilli())
		m.Generation = d.last
		d.mounts[path] = *m
	}
	b, _ := json.Marshal(d.mounts)
	if err := writeFile(d.mountsFile(), b, 0o600); err != nil {
		slog.Warn("the list of mounts cannot be written", "error", err)
	}
	return d.last
}

func (d *Daemon) noted(path string) (mounted, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m, ok := d.mounts[path]
	return m, ok
}

// notedOf lists the disks that were mounted for a profile.
func (d *Daemon) notedOf(profile string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for p, m := range d.mounts {
		if m.Profile == profile && filepath.Dir(p) == filepath.Join(d.dir, "disks", profile) {
			out = append(out, p)
		}
	}
	return out
}

func writeFile(path string, b []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path+".new", b, mode); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// Configure takes over new settings.
func (d *Daemon) Configure(s storage.Settings) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := map[string]bool{}
	for _, p := range s.Profiles {
		now[p.ID] = true
		w := d.workers[p.ID]
		if w == nil {
			w = &worker{d: d, id: p.ID, wake: make(chan struct{}, 1), jobs: make(chan job)}
			w.now.State = api.ModuleStateStarting
			d.workers[p.ID] = w
			d.wg.Go(w.loop)
		}
		w.tell(p, false)
	}
	for id, w := range d.workers {
		if !now[id] {
			w.tell(w.latest(), true)
		}
	}
	// A profile can have been deleted while this did not run.
	for path, m := range d.mounts {
		if d.workers[m.Profile] == nil {
			unmount(path)
			delete(d.mounts, path)
		}
	}
}

// Run answers at socket until ctx ends.
func (d *Daemon) Run(ctx context.Context, socket string, ready func()) error {
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	_ = os.Remove(socket)
	l, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(d.states()) })
	mux.HandleFunc("DELETE /{profile}/{disk}", func(w http.ResponseWriter, r *http.Request) {
		if err := d.delete(r.Context(), r.PathValue("profile"), r.PathValue("disk")); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
		}
	})
	s := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	ready()
	if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Leave ends the daemon. The disks stay, unless no profile is left or the machine stops.
func (d *Daemon) Leave(unused bool) {
	d.csi.stop()
	out, _ := exec.Command("systemctl", "is-system-running").Output()
	if stops := strings.TrimSpace(string(out)) == "stopping"; stops {
		// A NAS that is away must not hold up the end. Everything that used it has ended.
		for path := range maps.Clone(d.mounts) {
			unmount(path)
		}
		return
	}
	if !unused {
		return
	}
	d.Configure(storage.Settings{})
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Minute):
		slog.Warn("some disks are still in use")
	}
}

func (d *Daemon) states() []storage.State {
	d.mu.Lock()
	l := slices.Collect(maps.Values(d.workers))
	d.mu.Unlock()
	out := []storage.State{}
	for _, w := range l {
		out = append(out, w.state())
	}
	slices.SortFunc(out, func(a, b storage.State) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func (d *Daemon) delete(ctx context.Context, profile, disk string) error {
	d.mu.Lock()
	w := d.workers[profile]
	d.mu.Unlock()
	if w == nil {
		return errors.New("there is no such storage profile")
	}
	j := job{disk: disk, done: make(chan error, 1)}
	select {
	case w.jobs <- j:
	case <-ctx.Done():
		return errors.New("the storage system does not answer")
	}
	select {
	case err := <-j.done:
		return err
	case <-ctx.Done():
		return errors.New("the storage system does not answer")
	}
}

// identity is a number of this firewall that stays the same. Storage systems give access
// by the names that are made of it.
func (d *Daemon) identity() (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.name != "" {
		return d.name, nil
	}
	file := filepath.Join(d.state, "identity")
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		id := make([]byte, 16)
		_, _ = rand.Read(id)
		id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80
		h := hex.EncodeToString(id)
		b = []byte(h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:])
		err = writeFile(file, b, 0o600)
	}
	if err != nil {
		return "", err
	}
	d.name = string(b)
	return d.name, nil
}

type job struct {
	disk string
	done chan error
}

// worker looks after one profile.
type worker struct {
	d    *Daemon
	id   string
	wake chan struct{}
	jobs chan job

	mu      sync.Mutex
	p       storage.Profile
	gone    bool
	changed bool
	now     storage.State
	began   time.Time // of the step that runs

	// Only loop uses these.
	settled bool // all disks are as the settings say
}

func (w *worker) latest() storage.Profile {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.p
}

func (w *worker) tell(p storage.Profile, gone bool) {
	w.mu.Lock()
	if w.gone != gone || !reflect.DeepEqual(w.p, p) {
		w.p, w.gone, w.changed = p, gone, true
	}
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *worker) state() storage.State {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.now
	s.ID = w.id
	s.Disks = slices.Clone(s.Disks)
	if !w.began.IsZero() && time.Since(w.began) > stuck && s.State == api.ModuleStateRunning {
		s.State, s.Message = api.ModuleStateFault, where(w.p.Settings)+" does not answer"
	}
	return s
}

func where(p api.StorageProfile) string { return cmp.Or(model.Str(p.Server), "The storage system") }

func (w *worker) loop() {
	t := time.NewTicker(often)
	defer t.Stop()
	for {
		w.mu.Lock()
		p, gone := w.p, w.gone
		if w.changed {
			w.settled, w.changed = false, false
		}
		w.began = time.Now()
		before := w.now
		w.mu.Unlock()
		next, err := w.step(p, gone)
		if err != nil {
			next.State, next.Message = api.ModuleStateFault, sentence(err.Error())
			if before.Message != next.Message {
				slog.Warn("a storage profile does not work", "profile", p.Settings.Name, "error", err)
			}
		} else if before.State == api.ModuleStateFault && next.State == api.ModuleStateRunning {
			slog.Info("a storage profile works again", "profile", p.Settings.Name)
		}
		w.mu.Lock()
		w.now, w.began = next, time.Time{}
		w.mu.Unlock()
		if gone && err == nil {
			w.d.mu.Lock()
			back := !w.isGone()
			if !back {
				delete(w.d.workers, w.id)
			}
			w.d.mu.Unlock()
			if !back {
				return
			}
		}
		select {
		case <-t.C:
		case <-w.wake:
		case j := <-w.jobs:
			err := w.delete(p, j.disk)
			w.settled = false
			j.done <- err
		}
	}
}

func (w *worker) isGone() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.gone
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// base is where a share, or the file system on a LUN, is mounted.
func (w *worker) base() string { return filepath.Join(w.d.dir, "profiles", w.id) }

func (w *worker) diskDir(id string) string { return filepath.Join(w.d.dir, "disks", w.id, id) }

// step brings everything to where it should be, as far as possible now.
func (w *worker) step(p storage.Profile, gone bool) (storage.State, error) {
	if gone || model.Bool(p.Settings.Disabled) {
		s := storage.State{State: api.ModuleStateOff}
		for _, x := range p.Disks {
			s.Disks = append(s.Disks, stateOf(x, "The storage profile is off"))
		}
		return s, w.release(p)
	}
	if p.Settings.Type == api.StorageProfileTypeTruenas {
		return w.trueNAS(p)
	}
	return w.shared(p)
}

func stateOf(x storage.Disk, message string) storage.DiskState {
	return storage.DiskState{ID: x.ID, Workload: x.Workload, Path: x.Path, Machine: x.Machine, Message: message}
}

// release lets go of everything that the profile has.
func (w *worker) release(p storage.Profile) error {
	if p.Settings.Type == api.StorageProfileTypeTruenas {
		return w.dropTrueNAS(p)
	}
	w.dropBase()
	return w.disconnect(p.Settings)
}

// dropDisks unmounts the disks that are not in keep.
func (w *worker) dropDisks(keep func(id string) bool) {
	for _, path := range w.d.notedOf(w.id) {
		if !keep(filepath.Base(path)) {
			unmount(path)
			_ = os.Remove(path)
			w.d.note(path, nil)
		}
	}
}

// dropBase unmounts everything. Programs that still run keep what they have until they
// end.
func (w *worker) dropBase() {
	w.dropDisks(func(string) bool { return false })
	if _, ok := mountAt(w.base()); ok {
		unmount(w.base())
	}
	w.d.note(w.base(), nil)
}

// shared is for a file system with all disks of the profile in it: a share, or a LUN.
func (w *worker) shared(p storage.Profile) (storage.State, error) {
	s := storage.State{State: api.ModuleStateRunning}
	before := w.state()
	s.Size, s.Free, s.Disks = before.Size, before.Free, before.Disks
	// While it is away, what runs keeps its disks and waits. So they stay ready.
	waiting := func(err error) (storage.State, error) {
		if s.Disks == nil || !w.settled {
			s.Disks = nil
			for _, x := range p.Disks {
				s.Disks = append(s.Disks, stateOf(x, ""))
			}
		}
		return s, err
	}
	if block(p.Settings.Type) {
		name, err := w.initiator(p.Settings.Type)
		if err != nil {
			return waiting(err)
		}
		s.Initiator = name
	}
	key := connection(p.Settings)
	at, there := mountAt(w.base())
	known, _ := w.d.noted(w.base())
	if there && (known.Key != key || block(p.Settings.Type) && at.broken()) {
		w.settled = false
		w.dropBase()
		if known.Key != key {
			if err := w.disconnectKey(known.Key); err != nil {
				return waiting(err)
			}
		}
		there = false
	}
	if !there {
		w.settled = false
		w.dropBase()
		if err := w.connect(p.Settings); err != nil {
			return waiting(err)
		}
		w.d.note(w.base(), &mounted{Profile: w.id, Key: key})
	}
	if w.settled {
		var r checked
		if err := w.help(20*time.Second, "check", request{Base: w.base()}, &r); errors.Is(err, errSlow) {
			return waiting(fmt.Errorf("%s does not answer", where(p.Settings)))
		} else if err != nil {
			// Such as a share that was made again. The mount of before never works again.
			if !block(p.Settings.Type) {
				w.dropBase()
			}
			return waiting(err)
		}
		s.Size, s.Free = r.Size, r.Free
		if block(p.Settings.Type) && !linked(p.Settings) {
			return waiting(fmt.Errorf("%s does not answer", where(p.Settings)))
		}
		return s, nil
	}
	active := func(id string) bool {
		return slices.ContainsFunc(p.Disks, func(x storage.Disk) bool { return x.ID == id && !x.Off })
	}
	w.dropDisks(active)
	ask := request{Base: w.base(), Folder: folder(p.Settings), Profile: w.id, Target: filepath.Join(w.d.dir, "disks", w.id), Disks: p.Disks, Share: !block(p.Settings.Type), Bound: map[string]string{}}
	for _, path := range w.d.notedOf(w.id) {
		if _, ok := mountAt(path); ok {
			m, _ := w.d.noted(path)
			ask.Bound[filepath.Base(path)] = m.Place
		}
	}
	var r served
	err := w.help(time.Minute, "serve", ask, &r)
	if errors.Is(err, errSlow) {
		return waiting(fmt.Errorf("%s does not answer", where(p.Settings)))
	} else if err != nil {
		return waiting(err)
	}
	s.Size, s.Free, s.Disks = r.Size, r.Free, nil
	whole := true
	for _, x := range r.Disks {
		path := w.diskDir(x.ID)
		if x.Mounted {
			w.d.note(path, &mounted{Profile: w.id, Place: x.Place})
		}
		if x.Ready {
			m, _ := w.d.noted(path)
			x.Generation = m.Generation
		}
		whole = whole && x.Message == ""
		s.Disks = append(s.Disks, x.DiskState)
	}
	w.settled = whole
	return s, nil
}

// folder is where the disks are. A LUN is ours alone.
func folder(p api.StorageProfile) string {
	if block(p.Type) {
		return "."
	}
	return cmp.Or(strings.Trim(model.Str(p.Folder), "/"), "kuvryn-guard")
}

// delete deletes a disk that is in no configuration.
func (w *worker) delete(p storage.Profile, disk string) error {
	if slices.ContainsFunc(p.Disks, func(x storage.Disk) bool { return x.ID == disk }) {
		return errors.New("something uses this disk")
	}
	if p.Settings.Type == api.StorageProfileTypeTruenas {
		return w.deleteVolume(p, disk)
	}
	if _, ok := mountAt(w.base()); !ok {
		return fmt.Errorf("%s is not connected", where(p.Settings))
	}
	unmount(w.diskDir(disk))
	ask := request{Base: w.base(), Folder: folder(p.Settings), Profile: w.id, Disk: disk}
	if err := w.help(time.Minute, "delete", ask, nil); err != nil {
		return err
	}
	// It has another name by now, so the rest can take its time.
	go func() {
		if err := w.help(6*time.Hour, "purge", ask, nil); err != nil {
			slog.Warn("files of a deleted disk stay", "profile", p.Settings.Name, "error", err)
		}
	}()
	return nil
}

// errSlow says that something did not end in time.
var errSlow = errors.New("no answer in time")

// command runs a program, and does not wait for one that cannot even be killed.
func command(limit time.Duration, in []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = strings.NewReader(string(in))
	cmd.WaitDelay = time.Second
	var bad strings.Builder
	cmd.Stderr = &bad
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		defer cancel()
		out, err := cmd.Output()
		if ctx.Err() != nil {
			err = errSlow
		} else if text := strings.TrimSpace(bad.String()); err != nil && text != "" {
			err = &failed{text, err}
		}
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		return r.out, r.err
	case <-time.After(limit + 3*time.Second):
		return nil, errSlow
	}
}

// failed is a program that says why it did not work.
type failed struct {
	text string
	err  error
}

func (f *failed) Error() string { return f.text }
func (f *failed) Unwrap() error { return f.err }

// help does something with files in a process of its own.
func (w *worker) help(limit time.Duration, what string, ask request, out any) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	in, err := json.Marshal(ask)
	if err != nil {
		return err
	}
	b, err := command(limit, in, self, "helper", what)
	if err != nil {
		return err
	}
	var r answer
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(r.Result, out)
}

// point is a line of /proc/self/mountinfo.
type point struct {
	source  string
	options string // of the file system, not of the place
}

// broken reports whether Linux gave up on a file system that it could not write to.
func (p point) broken() bool {
	for o := range strings.SplitSeq(p.options, ",") {
		if o == "ro" || o == "emergency_ro" || o == "shutdown" {
			return true
		}
	}
	return false
}

// mountAt finds what is mounted at path, without touching it.
func mountAt(path string) (point, bool) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return point{}, false
	}
	return findMount(string(b), path)
}

func findMount(table, path string) (p point, ok bool) {
	for l := range strings.Lines(table) {
		f := strings.Fields(l)
		i := slices.Index(f, "-")
		if i < 5 || len(f) < i+4 || f[4] != path {
			continue
		}
		p, ok = point{source: f[i+2], options: f[i+3]}, true // the last one is on top
	}
	return p, ok
}

// unmount takes path away at once, also when its server is away.
func unmount(path string) {
	for range 8 { // one can lie over another
		if err := unix.Unmount(path, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW); err != nil {
			return
		}
	}
}
