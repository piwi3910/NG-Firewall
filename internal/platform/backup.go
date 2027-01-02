package platform

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/offsite"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/s3serve"
	"github.com/azrtydxb/Kuvryn-Guard/internal/seal"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	scheduleNote = "ngfw.local/schedule"
	contentsNote = "ngfw.local/contents"
	// settingsDir has the settings of what is in each backup, next to what Velero stores.
	settingsDir = "settings"
	veleroReady = 5 * time.Minute
	// looks is how often we ask for the state of Velero and of the destinations when
	// nothing happens. A NAS may sleep meanwhile.
	looks      = time.Minute
	placeLooks = 30 * time.Minute
	retryPlace = 2 * time.Minute
)

// Destinations reaches the destinations of backups.
type Destinations interface {
	Reach(api.BackupPlace) *offsite.Files
}

// Backups makes Velero back up and restore what runs on Kubernetes.
type Backups struct {
	// Places has to be set before Run.
	Places Destinations

	m       *Manager
	path    string // of state
	root    string // of the data
	address string // of our storage
	wake    chan struct{}
	where   func(password string) string // where Velero keeps what it encrypts with it

	mu      sync.Mutex
	state   backupState
	running *api.WorkloadBackupRun
	queue   []job
	stored  []storedBackup
	targets map[string]*target // by bucket

	// Only Run uses these.
	listener net.Listener
	looked   time.Time
	cleaned  bool
}

type backupState struct {
	// Key opens our storage for Velero.
	Key string `json:"key"`
	// Runs are the last ones of the schedules, by uuid.
	Runs map[string]lastRun `json:"runs"`
}

type lastRun struct {
	Time  time.Time `json:"time"`
	Error string    `json:"error,omitempty"`
}

// target is a destination in use.
type target struct {
	id, name string
	// dir is the directory of Velero, and others that there are more, for other passwords.
	dir    string
	others bool
	files  *offsite.Files
	tried  time.Time
	err    error
	// velero is what Velero says about it.
	velero string
	why    string
}

type job struct {
	schedule string // its uuid or name
	restore  *restoring
}

type restoring struct {
	id, bucket string
	// from is the name in the backup, and to the one that it gets here.
	from, to string
	machine  bool
}

// saved are the settings of something in a backup.
type saved struct {
	Container *api.Container      `json:"container,omitempty"`
	Machine   *api.VirtualMachine `json:"virtualMachine,omitempty"`
}

func (s saved) name() string {
	if s.Machine != nil {
		return s.Machine.Name
	}
	return s.Container.Name
}

// contents is what the description of a backup says about it. Who can read the destination
// can read this too.
type contents struct {
	Schedule string   `json:"schedule"`
	Firewall string   `json:"firewall"`
	Parts    []inside `json:"workloads"`
}

type inside struct {
	Name    string `json:"name"`
	Machine bool   `json:"virtualMachine,omitempty"`
	Missing string `json:"missing,omitempty"` // why it is not in the backup
}

type storedBackup struct {
	api.StoredWorkloadBackup
	schedule, bucket string
}

// UseBackups lets m back up containers and machines, and keeps what it knows in a file.
func (m *Manager) UseBackups(path string, p Destinations) *Backups {
	b := &Backups{Places: p, m: m, path: path, root: render.VolumesDir, address: fmt.Sprintf("%s:%d", render.PlatformAddress, gatewayPort), wake: make(chan struct{}, 1), targets: map[string]*target{}, where: directories()}
	_ = store.ReadJSON(path, &b.state) // missing on the first start
	if b.state.Key == "" {
		b.state.Key = rand.Text()
	}
	if b.state.Runs == nil {
		b.state.Runs = map[string]lastRun{}
	}
	m.mu.Lock()
	m.backups = b
	m.mu.Unlock()
	return b
}

func (b *Backups) poke() {
	select {
	case b.wake <- struct{}{}:
	default:
	}
}

func identity(uuid *api.Uuid, name string) string {
	if uuid != nil && *uuid != "" {
		return string(*uuid)
	}
	return name
}

// directories remembers the last answer, because finding it out is slow on purpose.
func directories() func(password string) string {
	var mu sync.Mutex
	var last, dir string
	return func(password string) string {
		mu.Lock()
		defer mu.Unlock()
		if dir == "" || password != last {
			name, err := seal.Name(password, "backups")
			if err != nil {
				return veleroDirectory // it never fails with these sizes
			}
			last, dir = password, veleroDirectory+name
		}
		return dir
	}
}

func (b *Backups) directory(c model.Config) string {
	if c.WorkloadBackup == nil {
		return veleroDirectory
	}
	return b.where(model.Str(c.WorkloadBackup.Password))
}

// bucket names a destination for Velero, with the directory in it. It changes when one of
// them is another, so that Velero does not take one for the other.
func bucket(p api.BackupPlace, dir string) string {
	where := fmt.Sprintf("%q", []string{string(p.Type), model.Str(p.Server), model.Str(p.Share), model.Str(p.Url), model.Str(p.Bucket), model.Str(p.Folder), model.Str(p.ClientId), model.Str(p.Tenant), dir})
	return fmt.Sprintf("d-%x", sha256.Sum256([]byte(identity(p.Uuid, p.Name)+where)))[:34]
}

// Run works until ctx ends.
func (b *Backups) Run(ctx context.Context) {
	if !b.m.enabled {
		return
	}
	go b.clock(ctx)
	defer b.close()
	for {
		b.m.mu.Lock()
		c := b.m.config
		b.m.mu.Unlock()
		if !model.BacksUpWorkloads(c) {
			b.close()
		} else if err := b.look(ctx, c); err == nil {
			b.work(ctx)
		} else if !errors.Is(err, errStarting) {
			slog.Warn("backups of containers and virtual machines", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-b.wake:
		case <-time.After(tick):
		}
	}
}

// close stops everything, when backups are off.
func (b *Backups) close() {
	if b.listener != nil {
		_ = b.listener.Close()
		b.listener = nil
	}
	b.mu.Lock()
	old := b.targets
	b.targets, b.stored, b.looked = map[string]*target{}, nil, time.Time{}
	b.queue = nil
	b.mu.Unlock()
	for _, t := range old {
		t.files.Close()
	}
}

// clock notes what is due each minute.
func (b *Backups) clock(ctx context.Context) {
	for {
		next := time.Now().Truncate(time.Minute).Add(time.Minute)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		b.m.mu.Lock()
		c := b.m.config
		b.m.mu.Unlock()
		b.due(c, next.In(model.Location(c)))
	}
}

func (b *Backups) due(c model.Config, t time.Time) {
	if !model.BacksUpWorkloads(c) {
		return
	}
	for _, s := range model.WorkloadSchedules(c) {
		if model.Bool(s.Disabled) || !model.Due(c, s.Days, s.Time, s.During, 0, t) {
			continue
		}
		// In a cluster, the other member has what does not run here.
		if x, y := model.Chosen(c, s); len(x)+len(y) > 0 {
			b.enqueue(job{schedule: identity(s.Uuid, s.Name)})
		}
	}
}

// enqueue adds j unless it waits already.
func (b *Backups) enqueue(j job) {
	b.mu.Lock()
	if j.restore != nil || !slices.ContainsFunc(b.queue, func(o job) bool { return o.restore == nil && o.schedule == j.schedule }) {
		b.queue = append(b.queue, j)
	}
	b.mu.Unlock()
	b.poke()
}

// client returns the connection to Kubernetes once Velero runs.
func (b *Backups) client() (*client, error) {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	if b.m.reach == nil {
		return nil, errStarting
	}
	return b.m.reach, nil
}

// look offers the destinations to Velero, and reads what it has.
func (b *Backups) look(ctx context.Context, c model.Config) error {
	if b.listener == nil {
		l, err := net.Listen("tcp", b.address)
		if err != nil {
			return errStarting // the interface with this address comes with Kubernetes
		}
		b.listener = l
		h := &http.Server{ReadHeaderTimeout: time.Minute, IdleTimeout: time.Minute, ReadTimeout: s3serve.Wait, Handler: &s3serve.Server{Key: b.state.Key, Bucket: b.files}}
		go func() { _ = h.Serve(l) }()
	}
	b.follow(c)
	b.try(ctx)
	k, err := b.client()
	if err != nil {
		return err
	}
	b.mu.Lock()
	busy := len(b.queue) > 0
	b.mu.Unlock()
	if !busy && time.Since(b.looked) < looks {
		return nil
	}
	if !b.cleaned {
		if err := b.clean(ctx, k); err != nil {
			return err
		}
		b.cleaned = true
	}
	if err := b.offer(ctx, k); err != nil {
		return err
	}
	if err := b.read(ctx, k); err != nil {
		return err
	}
	b.looked = time.Now()
	return nil
}

func (b *Backups) files(name string) s3serve.Files {
	b.mu.Lock()
	defer b.mu.Unlock()
	if t := b.targets[name]; t != nil {
		return t.files
	}
	return nil
}

// follow opens the destinations of c, and closes others.
func (b *Backups) follow(c model.Config) {
	want, dir := map[string]api.BackupPlace{}, b.directory(c)
	for _, p := range model.WorkloadDestinations(c) {
		if !model.Bool(p.Disabled) {
			want[bucket(p, dir)] = p
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, t := range b.targets {
		if _, ok := want[k]; !ok {
			go t.files.Close()
			delete(b.targets, k)
		}
	}
	for k, p := range want {
		t := b.targets[k]
		how, _ := json.Marshal(p)
		if t != nil && t.id == string(how) {
			t.files.Rest()
			continue
		}
		if t != nil {
			go t.files.Close()
		}
		b.targets[k] = &target{id: string(how), name: p.Name, dir: dir, files: b.Places.Reach(p)}
		b.looked = time.Time{}
	}
}

// try finds out which destinations answer.
func (b *Backups) try(ctx context.Context) {
	b.mu.Lock()
	var all []*target
	for _, t := range b.targets {
		wait := placeLooks
		if t.err != nil {
			wait = retryPlace
		}
		if time.Since(t.tried) > wait {
			all = append(all, t)
		}
	}
	b.mu.Unlock()
	var wg sync.WaitGroup
	for _, t := range all {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			l, err := t.files.List(ctx, "")
			b.mu.Lock()
			t.tried, t.err = time.Now(), err
			t.others = slices.ContainsFunc(l, func(e offsite.Entry) bool { return strings.HasPrefix(e.Name, veleroDirectory) }) &&
				!slices.ContainsFunc(l, func(e offsite.Entry) bool { return e.Name == t.dir })
			b.mu.Unlock()
		})
	}
	wg.Wait()
}

// The parts of the objects of Velero that count here.
type (
	veleroMeta struct {
		Name    string            `json:"name"`
		Labels  map[string]string `json:"labels"`
		Notes   map[string]string `json:"annotations"`
		Created time.Time         `json:"creationTimestamp"`
	}
	veleroPlace struct {
		Metadata veleroMeta `json:"metadata"`
		Status   struct {
			Phase   string `json:"phase"`
			Message string `json:"message"`
		} `json:"status"`
	}
	veleroBackup struct {
		Metadata veleroMeta `json:"metadata"`
		Spec     struct {
			Place string `json:"storageLocation"`
		} `json:"spec"`
		Status struct {
			Phase    string     `json:"phase"`
			Started  *time.Time `json:"startTimestamp"`
			Finished *time.Time `json:"completionTimestamp"`
			Reason   string     `json:"failureReason"`
			Invalid  []string   `json:"validationErrors"`
		} `json:"status"`
	}
	veleroRepository struct {
		Metadata veleroMeta `json:"metadata"`
		Spec     struct {
			Place string `json:"backupStorageLocation"`
		} `json:"spec"`
		Status struct {
			Cleaned time.Time `json:"lastMaintenanceTime"`
		} `json:"status"`
	}
	// veleroVolume is a PodVolumeBackup or a PodVolumeRestore.
	veleroVolume struct {
		Metadata veleroMeta `json:"metadata"`
		Spec     struct {
			Pod struct {
				Name string `json:"name"`
			} `json:"pod"`
		} `json:"spec"`
		Status struct {
			Phase    string `json:"phase"`
			Message  string `json:"message"`
			Progress struct {
				Total int64 `json:"totalBytes"`
				Done  int64 `json:"bytesDone"`
			} `json:"progress"`
		} `json:"status"`
	}
)

// offer tells Velero about the destinations.
func (b *Backups) offer(ctx context.Context, k *client) error {
	now, err := list[veleroPlace](ctx, k, "BackupStorageLocation", SystemNamespace)
	if err != nil {
		return b.starting(err)
	}
	b.mu.Lock()
	want, dirs := map[string]bool{}, map[string]string{} // and whether Velero sees it
	for n, t := range b.targets {
		t.velero, t.why = "", ""
		want[n], dirs[n] = false, t.dir
		for _, p := range now {
			if p.Metadata.Name == n {
				t.velero, t.why = p.Status.Phase, p.Status.Message
				want[n] = p.Status.Phase == "Available"
			}
		}
	}
	b.mu.Unlock()
	for n, seen := range want {
		// Velero takes no backup for one that it did not see when it looked last.
		often := "1m"
		if seen {
			often = "1h"
		}
		if err := k.apply(ctx, object{"apiVersion": "velero.io/v1", "kind": "BackupStorageLocation", "metadata": meta(n, SystemNamespace), "spec": object{
			"provider":            "aws",
			"credential":          object{"name": gatewaySecret, "key": "key"},
			"objectStorage":       object{"bucket": n, "prefix": dirs[n]},
			"config":              object{"region": "us-east-1", "s3ForcePathStyle": "true", "s3Url": "http://" + b.address},
			"validationFrequency": often,
			"backupSyncPeriod":    "10m",
		}}); err != nil {
			return b.starting(err)
		}
	}
	for _, p := range now {
		if _, ok := want[p.Metadata.Name]; !ok {
			// Else Velero goes on trying to clean up there.
			l, err := list[veleroRepository](ctx, k, "BackupRepository", SystemNamespace)
			if err != nil {
				return err
			}
			for _, r := range l {
				if r.Spec.Place == p.Metadata.Name {
					if err := k.remove(ctx, "BackupRepository", SystemNamespace, r.Metadata.Name); err != nil {
						return err
					}
				}
			}
			if err := k.remove(ctx, "BackupStorageLocation", SystemNamespace, p.Metadata.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// starting tells apart that the definitions of Velero are not there yet.
func (b *Backups) starting(err error) error {
	if errors.Is(err, errNotThere) {
		return errStarting
	}
	return err
}

var backupPhases = map[string]api.StoredWorkloadBackupState{
	"Completed": api.StoredWorkloadBackupStateComplete, "PartiallyFailed": api.StoredWorkloadBackupStatePartial,
	"Failed": api.StoredWorkloadBackupStateFailed, "FailedValidation": api.StoredWorkloadBackupStateFailed, "Deleting": api.StoredWorkloadBackupStateDeleting,
}

// read lists the backups that Velero knows.
func (b *Backups) read(ctx context.Context, k *client) error {
	all, err := list[veleroBackup](ctx, k, "Backup", SystemNamespace)
	if err != nil {
		return b.starting(err)
	}
	volumes, err := list[veleroVolume](ctx, k, "PodVolumeBackup", SystemNamespace)
	if err != nil {
		return b.starting(err)
	}
	b.mu.Lock()
	known := map[string]bool{}
	for n := range b.targets {
		known[n] = true
	}
	b.mu.Unlock()
	var out []storedBackup
	for _, x := range all {
		if !known[x.Spec.Place] {
			// Its destination is gone from the configuration. The files there stay.
			if err := k.remove(ctx, "Backup", SystemNamespace, x.Metadata.Name); err != nil {
				return err
			}
			continue
		}
		out = append(out, describe(x, volumes))
	}
	slices.SortFunc(out, func(a, b storedBackup) int { return b.Started.Compare(a.Started) })
	b.mu.Lock()
	b.stored = out
	b.mu.Unlock()
	return nil
}

func describe(x veleroBackup, volumes []veleroVolume) storedBackup {
	var what contents
	_ = json.Unmarshal([]byte(x.Metadata.Notes[contentsNote]), &what)
	s := storedBackup{bucket: x.Spec.Place, schedule: x.Metadata.Labels[scheduleNote]}
	s.Id, s.Schedule, s.Started, s.Finished = x.Metadata.Name, what.Schedule, x.Metadata.Created, x.Status.Finished
	if x.Status.Started != nil {
		s.Started = *x.Status.Started
	}
	if what.Firewall != "" {
		s.Firewall = &what.Firewall
	}
	state, over := backupPhases[x.Status.Phase]
	if s.State = state; !over {
		s.State = api.StoredWorkloadBackupStateRunning
	}
	if m := strings.Join(append(x.Status.Invalid, x.Status.Reason), ". "); m != "" {
		s.Message = &m
	}
	s.Workloads = []api.StoredWorkload{}
	some, every := false, true
	for _, p := range what.Parts {
		w := api.StoredWorkload{Name: p.Name, Type: api.StoredWorkloadTypeContainer}
		if p.Machine {
			w.Type = api.StoredWorkloadTypeVirtualMachine
		}
		why := p.Missing
		for _, v := range volumes {
			if v.Metadata.Labels["velero.io/backup-name"] != x.Metadata.Name || v.Spec.Pod.Name != p.Name {
				continue
			}
			w.Stored = v.Status.Phase == "Completed"
			w.Bytes, why = &v.Status.Progress.Total, v.Status.Message
		}
		if over && !w.Stored {
			if why == "" {
				why = "Velero did not store it"
			}
			w.Message = &why
		}
		some, every = some || w.Stored, every && w.Stored
		s.Workloads = append(s.Workloads, w)
	}
	switch {
	case s.State != api.StoredWorkloadBackupStateComplete && s.State != api.StoredWorkloadBackupStatePartial:
	case !some:
		s.State = api.StoredWorkloadBackupStateFailed
	case !every:
		s.State = api.StoredWorkloadBackupStatePartial
	}
	return s
}

// work does what waits, one after the other.
func (b *Backups) work(ctx context.Context) {
	for ctx.Err() == nil {
		b.mu.Lock()
		if len(b.queue) == 0 {
			b.mu.Unlock()
			return
		}
		j := b.queue[0]
		b.queue = b.queue[1:]
		b.mu.Unlock()
		b.m.mu.Lock()
		c := b.m.config
		b.m.mu.Unlock()
		if !model.BacksUpWorkloads(c) {
			return
		}
		if j.restore != nil {
			b.restore(ctx, *j.restore)
		} else {
			b.backup(ctx, c, j.schedule)
		}
		b.mu.Lock()
		b.running = nil
		b.mu.Unlock()
		if k, err := b.client(); err == nil {
			_ = b.read(ctx, k)
		}
	}
}

func (b *Backups) begin(restore bool, name string) {
	b.mu.Lock()
	b.running = &api.WorkloadBackupRun{Restore: restore, Name: name, Step: "Waiting for Velero", Started: time.Now()}
	b.mu.Unlock()
}

func (b *Backups) say(step string) {
	b.mu.Lock()
	r := *b.running
	r.Step, r.Bytes, r.TotalBytes = step, nil, nil
	b.running = &r
	b.mu.Unlock()
}

func (b *Backups) progress(volumes []veleroVolume, label, name string) {
	var done, total int64
	for _, v := range volumes {
		if v.Metadata.Labels[label] == name {
			done, total = done+v.Status.Progress.Done, total+v.Status.Progress.Total
		}
	}
	if total == 0 {
		return
	}
	b.mu.Lock()
	r := *b.running
	r.Bytes, r.TotalBytes = &done, &total
	b.running = &r
	b.mu.Unlock()
}

// until calls f every few seconds until it says that it is done.
func until(ctx context.Context, limit time.Duration, late string, f func() (bool, error)) error {
	for end := time.Now().Add(limit); ; {
		if done, err := f(); done || err != nil {
			return err
		}
		if time.Now().After(end) {
			return errors.New(late)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// ready waits until Velero takes work for a destination.
func (b *Backups) ready(ctx context.Context, bucket string) (*client, *target, error) {
	b.mu.Lock()
	t := b.targets[bucket]
	b.mu.Unlock()
	if t == nil {
		return nil, nil, errors.New("its destination is off or does not exist any more")
	}
	// This also tells what is wrong better than Velero can.
	_, err := t.files.List(ctx, settingsDir)
	b.mu.Lock()
	t.tried, t.err = time.Now(), err
	b.mu.Unlock()
	if err != nil {
		return nil, nil, fmt.Errorf("the destination %s does not work: %w", t.name, err)
	}
	var k *client
	last := "Velero does not start"
	err = until(ctx, veleroReady, last, func() (bool, error) {
		if k, err = b.client(); err != nil {
			return false, nil
		}
		b.m.mu.Lock()
		s := b.m.modules[backupModule]
		b.m.mu.Unlock()
		if s.State == api.ModuleStateFault {
			return false, fmt.Errorf("Velero does not work: %s", model.Str(s.Message))
		}
		if s.State != api.ModuleStateRunning {
			return false, nil
		}
		if err := b.offer(ctx, k); err != nil {
			return false, nil
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		if t.velero == "Unavailable" {
			last = "Velero cannot use the destination: " + t.why
		}
		return t.velero == "Available", nil
	})
	if err != nil && err.Error() == "Velero does not start" {
		err = errors.New(last)
	}
	return k, t, err
}

var notInID = regexp.MustCompile(`[^a-z0-9]+`)

// backup runs a schedule.
func (b *Backups) backup(ctx context.Context, c model.Config, schedule string) {
	all := model.WorkloadSchedules(c)
	i := slices.IndexFunc(all, func(s api.WorkloadBackupSchedule) bool { return identity(s.Uuid, s.Name) == schedule })
	if i < 0 {
		return
	}
	s := all[i]
	b.begin(false, s.Name)
	slog.Info("backup of containers and virtual machines begins", "schedule", s.Name)
	err := b.store(ctx, c, s)
	if ctx.Err() != nil {
		return
	}
	b.mu.Lock()
	before := b.state.Runs[schedule]
	now := lastRun{Time: time.Now()}
	if err != nil {
		now.Error = sentence(err.Error())
	}
	for id := range b.state.Runs {
		if !slices.ContainsFunc(all, func(s api.WorkloadBackupSchedule) bool { return identity(s.Uuid, s.Name) == id }) {
			delete(b.state.Runs, id)
		}
	}
	b.state.Runs[schedule] = now
	b.save()
	b.mu.Unlock()
	switch {
	case err != nil:
		b.m.publish("workload-backup-failed", s.Name, fmt.Sprintf("The backup %s of containers and virtual machines failed: %v", s.Name, err))
	case before.Error != "":
		b.m.publish("workload-backup-works", s.Name, fmt.Sprintf("The backup %s of containers and virtual machines works again", s.Name))
	default:
		slog.Info("backup of containers and virtual machines is complete", "schedule", s.Name)
	}
}

// save needs b.mu.
func (b *Backups) save() {
	v, err := json.Marshal(b.state)
	if err == nil {
		err = store.Write(b.path, v, 0o600)
	}
	if err != nil {
		slog.Error("the state of backups is not saved", "error", err)
	}
}

// staged is the one volume that Velero reads or writes for something.
func staged(namespace, name, path string) []object {
	volume := namespace + "-" + name
	m := func(n, ns string) object {
		x := meta(n, ns)
		x["labels"].(object)[appLabel] = name
		return x
	}
	return []object{
		{"apiVersion": "v1", "kind": "PersistentVolume", "metadata": m(volume, ""), "spec": object{
			"capacity": object{"storage": "1Gi"}, "accessModes": []string{"ReadWriteOnce"}, "persistentVolumeReclaimPolicy": "Retain", "storageClassName": "",
			"claimRef": object{"namespace": namespace, "name": name},
			"local":    object{"path": path},
			"nodeAffinity": object{"required": object{"nodeSelectorTerms": []object{{"matchExpressions": []object{
				{"key": "kubernetes.io/hostname", "operator": "In", "values": []string{"ngfw"}},
			}}}}},
		}},
		{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": m(name, namespace), "spec": object{
			"storageClassName": "", "volumeName": volume, "accessModes": []string{"ReadWriteOnce"}, "resources": object{"requests": object{"storage": "1Gi"}},
		}},
	}
}

// stage is a pod that does nothing but have that volume.
func stage(name string) object {
	return object{"apiVersion": "v1", "kind": "Pod", "metadata": meta(name, stagingNamespace), "spec": object{
		"hostNetwork": true, "automountServiceAccountToken": false, "enableServiceLinks": false, "terminationGracePeriodSeconds": 0, "tolerations": always,
		"containers": []object{{
			"name": "data", "image": render.PauseImage, "imagePullPolicy": "Never",
			"securityContext": object{"readOnlyRootFilesystem": true, "allowPrivilegeEscalation": false, "capabilities": object{"drop": []string{"ALL"}}},
			"volumeMounts":    []object{{"name": "data", "mountPath": "/data"}},
		}},
		"volumes": []object{{"name": "data", "persistentVolumeClaim": object{"claimName": name}}},
	}}
}

func (b *Backups) store(ctx context.Context, c model.Config, s api.WorkloadBackupSchedule) error {
	var place api.BackupPlace
	for _, p := range model.WorkloadDestinations(c) {
		if p.Name == s.Destination {
			place = p
		}
	}
	k, t, err := b.ready(ctx, bucket(place, b.directory(c)))
	if err != nil {
		return err
	}
	settings := b.settings(c, s)
	if len(settings) == 0 {
		return errors.New("there is nothing to back up")
	}
	what := contents{Schedule: s.Name, Firewall: c.System.Hostname}
	b.say("Taking a snapshot of the disks")
	defer b.unstage(k)
	thaw := b.freeze(ctx, settings)
	there, err := snapshot(ctx, b.root, settings)
	thaw()
	if err != nil {
		return fmt.Errorf("no snapshot of the disks: %w", err)
	}
	some := false
	for _, x := range settings {
		p := inside{Name: x.name(), Machine: x.Machine != nil, Missing: there[x.name()]}
		what.Parts = append(what.Parts, p)
		if p.Missing != "" {
			continue
		}
		some = true
		for _, o := range append(staged(stagingNamespace, p.Name, filepath.Join(snapshotDir(b.root), p.Name)), stage(p.Name)) {
			if err := k.apply(ctx, o); err != nil {
				return err
			}
		}
	}
	if !some {
		return errors.New(what.Parts[0].Name + ": " + what.Parts[0].Missing)
	}
	if err := until(ctx, 3*time.Minute, "Kubernetes does not open the snapshot", func() (bool, error) {
		pods, err := k.pods(ctx, stagingNamespace)
		for _, p := range pods {
			if p.Status.Phase != "Running" {
				return false, nil
			}
		}
		return err == nil, nil
	}); err != nil {
		return err
	}
	id := strings.Trim(notInID.ReplaceAllString(strings.ToLower(s.Name), "-"), "-") + "-" + time.Now().UTC().Format("20060102-150405")
	b.say("Storing the settings")
	if err := writeSettings(ctx, t.files, id, model.Str(c.WorkloadBackup.Password), settings); err != nil {
		return fmt.Errorf("the settings are not stored: %w", err)
	}
	about, _ := json.Marshal(what)
	m := meta(id, SystemNamespace)
	m["labels"].(object)[scheduleNote] = identity(s.Uuid, s.Name)
	m["annotations"] = object{contentsNote: string(about)}
	if err := k.apply(ctx, object{"apiVersion": "velero.io/v1", "kind": "Backup", "metadata": m, "spec": object{
		"includedNamespaces":       []string{stagingNamespace},
		"includedResources":        []string{"pods", "persistentvolumeclaims", "persistentvolumes"},
		"storageLocation":          bucket(place, b.directory(c)),
		"defaultVolumesToFsBackup": true,
		"snapshotVolumes":          false,
		// We delete them ourselves. Otherwise all would be gone some time after the last
		// one that worked.
		"ttl": "876000h",
	}}); err != nil {
		return err
	}
	b.say("Copying what changed")
	var done storedBackup
	err = until(ctx, 48*time.Hour, "it takes longer than two days", func() (bool, error) {
		var x veleroBackup
		if err := k.do(ctx, http.MethodGet, resource("Backup", SystemNamespace)+"/"+url.PathEscape(id), nil, &x); errors.Is(err, errNotThere) {
			return false, errors.New("somebody deleted it")
		} else if err != nil {
			return false, nil // Kubernetes restarts now and then
		}
		volumes, err := list[veleroVolume](ctx, k, "PodVolumeBackup", SystemNamespace)
		if err != nil {
			return false, nil
		}
		b.progress(volumes, "velero.io/backup-name", id)
		done = describe(x, volumes)
		return done.State != api.StoredWorkloadBackupStateRunning, nil
	})
	if err != nil {
		return err
	}
	b.say("Cleaning up")
	if err := b.read(ctx, k); err != nil {
		slog.Warn("the list of backups is not complete", "error", err)
	} else {
		b.retire(ctx, k, identity(s.Uuid, s.Name), model.KeptWorkloads(s))
	}
	if done.State == api.StoredWorkloadBackupStateComplete {
		return nil
	}
	var bad []string
	for _, w := range done.Workloads {
		if !w.Stored {
			bad = append(bad, w.Name+": "+model.Str(w.Message))
		}
	}
	if len(bad) == 0 {
		bad = []string{model.Str(done.Message)}
	}
	return errors.New(strings.Join(bad, ". "))
}

// settings are those of what s backs up, as people see them.
func (b *Backups) settings(here model.Config, s api.WorkloadBackupSchedule) []saved {
	b.m.mu.Lock()
	seen := b.m.entered
	b.m.mu.Unlock()
	containers, machines := model.Chosen(here, s)
	var out []saved
	for _, x := range containers {
		for _, y := range model.Containers(seen) {
			if y.Name == x.Name {
				x = y
			}
		}
		out = append(out, saved{Container: &x})
	}
	for _, x := range machines {
		for _, y := range model.Machines(seen) {
			if y.Name == x.Name {
				x = y
			}
		}
		out = append(out, saved{Machine: &x})
	}
	return out
}

// retire deletes what a schedule does not keep.
func (b *Backups) retire(ctx context.Context, k *client, schedule string, keep int) {
	b.mu.Lock()
	all := slices.Clone(b.stored)
	b.mu.Unlock()
	for _, id := range surplus(all, schedule, keep) {
		if err := b.delete(ctx, k, id); err != nil {
			slog.Warn("an old backup is not deleted", "backup", id, "error", err)
		}
	}
}

// surplus lists the backups that are too many. all has the newest first. The last one that is
// complete stays in any case.
func surplus(all []storedBackup, schedule string, keep int) []string {
	var out []string
	n, complete := 0, false
	for _, x := range all {
		if x.schedule != schedule || x.State == api.StoredWorkloadBackupStateRunning || x.State == api.StoredWorkloadBackupStateDeleting {
			continue
		}
		if x.State == api.StoredWorkloadBackupStateFailed {
			out = append(out, x.Id)
			continue
		}
		n++
		first := !complete && x.State == api.StoredWorkloadBackupStateComplete
		complete = complete || first
		if n > keep && !first {
			out = append(out, x.Id)
		}
	}
	return out
}

func (b *Backups) delete(ctx context.Context, k *client, id string) error {
	var x *storedBackup
	b.mu.Lock()
	for i := range b.stored {
		if b.stored[i].Id == id {
			b.stored[i].State = api.StoredWorkloadBackupStateDeleting
			x = &b.stored[i]
		}
	}
	var t *target
	if x != nil {
		t = b.targets[x.bucket]
	}
	b.mu.Unlock()
	if t == nil {
		return fs.ErrNotExist
	}
	m := meta(id, SystemNamespace)
	m["labels"].(object)["velero.io/backup-name"] = id
	if err := k.apply(ctx, object{"apiVersion": "velero.io/v1", "kind": "DeleteBackupRequest", "metadata": m, "spec": object{"backupName": id}}); err != nil {
		return err
	}
	return t.files.Remove(ctx, settingsDir+"/"+id+".json")
}

// unstage takes away what a backup needed.
func (b *Backups) unstage(k *client) {
	// Also when the firewall stops.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := b.empty(ctx, k, stagingNamespace); err != nil {
		slog.Warn("the snapshot for a backup is still in use", "error", err)
		return
	}
	if err := dropSnapshot(ctx, b.root); err != nil {
		slog.Warn("the snapshot for a backup is not deleted", "error", err)
	}
	// Volumes stay for what is there, because Velero compares the next backup by them.
	b.m.mu.Lock()
	c := b.m.config
	b.m.mu.Unlock()
	names, err := k.names(ctx, "PersistentVolumeClaim", stagingNamespace)
	if err != nil {
		return
	}
	for _, n := range names {
		if x, y := lookup(c, n); x == nil && y == nil {
			_ = k.remove(ctx, "PersistentVolumeClaim", stagingNamespace, n)
			_ = k.remove(ctx, "PersistentVolume", "", stagingNamespace+"-"+n)
		}
	}
}

func lookup(c model.Config, name string) (*api.Container, *api.VirtualMachine) {
	for _, x := range model.Containers(c) {
		if x.Name == name {
			return &x, nil
		}
	}
	for _, x := range model.Machines(c) {
		if x.Name == name {
			return nil, &x
		}
	}
	return nil, nil
}

// empty ends the pods of a namespace, and waits until they are gone.
func (b *Backups) empty(ctx context.Context, k *client, namespace string) error {
	return until(ctx, time.Minute, "a pod does not end", func() (bool, error) {
		pods, err := k.pods(ctx, namespace)
		if err != nil {
			return false, err
		}
		for _, p := range pods {
			if p.Metadata.Deleting == nil {
				if err := k.remove(ctx, "Pod", namespace, p.Metadata.Name); err != nil {
					return false, err
				}
			}
		}
		return len(pods) == 0, nil
	})
}

// clean takes away what an interruption left.
func (b *Backups) clean(ctx context.Context, k *client) error {
	restores, err := k.names(ctx, "Restore", SystemNamespace)
	if err != nil {
		return b.starting(err)
	}
	for _, n := range restores {
		if err := k.remove(ctx, "Restore", SystemNamespace, n); err != nil {
			return err
		}
	}
	b.unstage(k)
	claims, err := k.names(ctx, "PersistentVolumeClaim", restoreNamespace)
	if err != nil {
		return b.starting(err)
	}
	for _, n := range claims {
		b.unrestore(k, n)
	}
	return tidy(b.root)
}

type sealedSettings struct {
	Salt string `json:"salt"`
	Data string `json:"data"`
}

func writeSettings(ctx context.Context, f *offsite.Files, id, password string, l []saved) error {
	v, err := json.Marshal(l)
	if err != nil {
		return err
	}
	s := sealedSettings{Salt: seal.Salt()}
	key, err := seal.FromPassword(password, s.Salt)
	if err != nil {
		return err
	}
	s.Data = key.Seal(string(v))
	if v, err = json.Marshal(s); err != nil {
		return err
	}
	return f.Put(ctx, settingsDir+"/"+id+".json", v)
}

func readSettings(ctx context.Context, f *offsite.Files, id, password string) (out []saved, err error) {
	v, err := f.Get(ctx, settingsDir+"/"+id+".json", 0, -1)
	if err != nil {
		return nil, err
	}
	var s sealedSettings
	if err := json.Unmarshal(v, &s); err != nil {
		return nil, err
	}
	key, err := seal.FromPassword(password, s.Salt)
	if err != nil {
		return nil, err
	}
	text, err := key.Open(s.Data)
	if err != nil {
		return nil, errors.New("it was made with another password")
	}
	return out, json.Unmarshal([]byte(text), &out)
}
