package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/machines"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// Hold keeps containers and machines from running while their data is exchanged.
func (m *Manager) hold(name string, on bool) {
	m.mu.Lock()
	if m.held == nil {
		m.held = map[string]bool{}
	}
	if on {
		m.held[name] = true
	} else {
		delete(m.held, name)
	}
	m.mu.Unlock()
	m.poke()
}

// restoresMachine tells whether a machine only stands still for a moment.
func (m *Manager) restoresMachine() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(model.Machines(m.config), func(x api.VirtualMachine) bool { return m.held[x.Name] && !model.Bool(x.Disabled) })
}

// without returns c with what is held switched off.
func (m *Manager) without(c model.Config) model.Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.held) == 0 && len(m.paused) == 0 {
		return c
	}
	if c.Containers != nil {
		l := slices.Clone(*c.Containers)
		for i := range l {
			if m.held[l[i].Name] || m.whyPaused(l[i].Name) != "" {
				l[i].Disabled = model.Ptr(true)
			}
		}
		c.Containers = &l
	}
	if c.VirtualMachines != nil {
		l := slices.Clone(*c.VirtualMachines)
		for i := range l {
			if m.held[l[i].Name] {
				l[i].Disabled = model.Ptr(true)
			}
		}
		c.VirtualMachines = &l
	}
	return c
}

// freeze asks the systems in running machines to write everything to their disks and then
// wait. Most need the QEMU guest agent for it. Without, a disk is as after a power cut.
func (b *Backups) freeze(ctx context.Context, l []saved) (thaw func()) {
	var frozen []string
	ask := func(ctx context.Context, name, what string, body any) error {
		k, err := b.m.runningMachine(name)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		return k.do(ctx, http.MethodPut, subresources+url.PathEscape(name)+"/"+what, body, nil)
	}
	for _, x := range l {
		if x.Machine == nil || model.Bool(x.Machine.Disabled) {
			continue
		}
		if err := ask(ctx, x.Machine.Name, "freeze", object{"unfreezeTimeout": "1m0s"}); err != nil {
			slog.Info("a virtual machine is backed up without asking its system", "machine", x.Machine.Name, "error", err)
			continue
		}
		frozen = append(frozen, x.Machine.Name)
	}
	return func() {
		for _, n := range frozen {
			if err := ask(context.WithoutCancel(ctx), n, "unfreeze", object{}); err != nil {
				slog.Warn("a virtual machine goes on by itself after a minute", "machine", n, "error", err)
			}
		}
	}
}

func (b *Backups) restore(ctx context.Context, r restoring) {
	b.begin(true, r.to)
	b.m.returns(r.to)
	err := b.bringBack(ctx, r)
	b.m.hold(r.to, false)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		b.m.publish("workload-backup-restore-failed", r.to, fmt.Sprintf("%s was not restored: %v", r.to, err))
		return
	}
	b.m.publish("workload-backup-restored", r.to, fmt.Sprintf("The data of %s was restored from the backup %s", r.to, r.id))
}

func (b *Backups) unrestore(k *client, name string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, err := range []error{
		k.remove(ctx, "Restore", SystemNamespace, "restore-"+name),
		b.empty(ctx, k, restoreNamespace),
		k.remove(ctx, "PersistentVolumeClaim", restoreNamespace, name),
		k.remove(ctx, "PersistentVolume", "", restoreNamespace+"-"+name),
	} {
		if err != nil {
			slog.Warn("something of a restore stays in Kubernetes", "error", err)
		}
	}
}

func (b *Backups) bringBack(ctx context.Context, r restoring) error {
	k, _, err := b.ready(ctx, r.bucket)
	if err != nil {
		return err
	}
	to := filepath.Join(b.root, restoredDir, r.to)
	if err := os.RemoveAll(to); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(to, 0o755); err != nil { //nolint:gosec // as Kubernetes makes them
		return err
	}
	defer os.RemoveAll(to)
	if r.machine {
		machines.NoCopyOnWrite(to) // all files below get this too
	}
	b.say("Fetching the data")
	// The pod in the backup has this name, and its claim too.
	defer b.unrestore(k, r.from)
	for _, o := range staged(restoreNamespace, r.from, to) {
		if err := k.apply(ctx, o); err != nil {
			return err
		}
	}
	name := "restore-" + r.from
	if err := k.apply(ctx, object{"apiVersion": "velero.io/v1", "kind": "Restore", "metadata": meta(name, SystemNamespace), "spec": object{
		"backupName":         r.id,
		"includedNamespaces": []string{stagingNamespace},
		"includedResources":  []string{"pods"},
		"namespaceMapping":   object{stagingNamespace: restoreNamespace},
		"labelSelector":      object{"matchLabels": object{appLabel: r.from}},
		"uploaderConfig":     object{"writeSparseFiles": true},
		"restorePVs":         false,
	}}); err != nil {
		return err
	}
	if err := until(ctx, 48*time.Hour, "it takes longer than two days", func() (bool, error) {
		var x veleroBackup // it has the same state
		if err := k.do(ctx, http.MethodGet, resource("Restore", SystemNamespace)+"/"+url.PathEscape(name), nil, &x); errors.Is(err, errNotThere) {
			return false, errors.New("somebody deleted it")
		} else if err != nil {
			return false, nil // Kubernetes restarts now and then
		}
		volumes, err := list[veleroVolume](ctx, k, "PodVolumeRestore", SystemNamespace)
		if err != nil {
			return false, nil
		}
		b.progress(volumes, "velero.io/restore-name", name)
		for _, v := range volumes {
			if v.Metadata.Labels["velero.io/restore-name"] == name && v.Status.Phase == "Failed" {
				return false, errors.New(v.Status.Message)
			}
		}
		switch x.Status.Phase {
		case "Completed":
			if !slices.ContainsFunc(volumes, func(v veleroVolume) bool {
				return v.Metadata.Labels["velero.io/restore-name"] == name && v.Status.Phase == "Completed"
			}) {
				return false, errors.New("the backup has no data of it")
			}
			return true, nil
		case "Failed", "FailedValidation", "PartiallyFailed":
			why := x.Status.Reason
			if len(x.Status.Invalid) > 0 {
				why = x.Status.Invalid[0]
			}
			if why == "" {
				why = "Velero could not restore all of it"
			}
			return false, errors.New(why)
		}
		return false, nil
	}); err != nil {
		return err
	}
	if err := b.empty(ctx, k, restoreNamespace); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(to, ".velero")); err != nil {
		return err
	}
	b.say("Exchanging the data")
	if err := b.stop(ctx, k, r.to); err != nil {
		return err
	}
	if err := exchange(b.root, r.to); err != nil {
		return err
	}
	// It starts while the old data goes.
	b.m.hold(r.to, false)
	if err := os.RemoveAll(filepath.Join(b.root, replaced+r.to)); err != nil {
		slog.Warn("the data before a restore is not deleted", "name", r.to, "error", err)
	}
	return nil
}

// stop waits until nothing uses the data of name, and keeps it so.
func (b *Backups) stop(ctx context.Context, k *client, name string) error {
	b.m.mu.Lock()
	from := b.m.steps
	b.m.mu.Unlock()
	b.m.hold(name, true)
	return until(ctx, 2*shutdownTime*time.Second, name+" does not stop", func() (bool, error) {
		b.m.mu.Lock()
		// One step may have begun before the hold.
		seen := b.m.steps >= from+2
		b.m.mu.Unlock()
		if !seen {
			b.m.poke()
			return false, nil
		}
		pods, err := k.pods(ctx, UserNamespace)
		if err != nil {
			return false, nil
		}
		return !slices.ContainsFunc(pods, func(p pod) bool { return p.Metadata.Labels[appLabel] == name }), nil
	})
}

// Errors of what somebody asks for.
var (
	ErrNoBackup   = errors.New("there is no such backup")
	ErrNotStored  = errors.New("the backup does not have it")
	ErrBackupsOff = errors.New("backups of containers and virtual machines are off")
)

// Start runs a schedule now.
func (b *Backups) Start(name string) error {
	c := b.configuration()
	if !model.BacksUpWorkloads(c) {
		return ErrBackupsOff
	}
	for _, s := range model.WorkloadSchedules(c) {
		if s.Name == name {
			b.enqueue(job{schedule: identity(s.Uuid, s.Name)})
			return nil
		}
	}
	return fs.ErrNotExist
}

func (b *Backups) configuration() model.Config {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	return b.m.config
}

func (b *Backups) find(id string) (storedBackup, *target) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, x := range b.stored {
		if x.Id == id {
			return x, b.targets[x.bucket]
		}
	}
	return storedBackup{}, nil
}

// Delete deletes a backup.
func (b *Backups) Delete(ctx context.Context, id string) error {
	x, t := b.find(id)
	if t == nil {
		return ErrNoBackup
	}
	if x.State == api.StoredWorkloadBackupStateRunning {
		return errors.New("this backup still runs")
	}
	k, err := b.client()
	if err != nil {
		return err
	}
	return b.delete(ctx, k, id)
}

// Settings are those that something had when it was backed up.
func (b *Backups) Settings(ctx context.Context, id, name string) (*api.Container, *api.VirtualMachine, error) {
	_, t := b.find(id)
	if t == nil {
		return nil, nil, ErrNoBackup
	}
	c := b.configuration()
	if c.WorkloadBackup == nil {
		return nil, nil, ErrBackupsOff
	}
	l, err := readSettings(ctx, t.files, id, model.Str(c.WorkloadBackup.Password))
	if err != nil {
		return nil, nil, fmt.Errorf("the settings in the backup cannot be read: %w", err)
	}
	for _, x := range l {
		if x.name() == name {
			return x.Container, x.Machine, nil
		}
	}
	return nil, nil, ErrNotStored
}

// Restore brings back the data of name from a backup, for the container or machine that is
// called to here. What is called so does not run until its data is there.
func (b *Backups) Restore(id, name, to string) error {
	x, t := b.find(id)
	if t == nil {
		return ErrNoBackup
	}
	for _, w := range x.Workloads {
		if w.Name != name || !w.Stored {
			continue
		}
		b.mu.Lock()
		twice := b.running != nil && b.running.Restore && b.running.Name == to ||
			slices.ContainsFunc(b.queue, func(j job) bool { return j.restore != nil && j.restore.to == to })
		b.mu.Unlock()
		if twice {
			return fmt.Errorf("%s is being restored already", to)
		}
		if c, m := lookup(b.configuration(), to); c == nil && m == nil {
			b.m.hold(to, true) // somebody may commit its settings before the data is there
		}
		b.enqueue(job{restore: &restoring{id: id, bucket: x.bucket, from: name, to: to, machine: w.Type == api.StoredWorkloadTypeVirtualMachine}})
		return nil
	}
	return ErrNotStored
}

// Status tells about everything. host gives the key that a server showed.
func (b *Backups) Status(now time.Time, host func(api.BackupPlace) string) api.WorkloadBackupStatus {
	c := b.configuration()
	out := api.WorkloadBackupStatus{Destinations: []api.WorkloadDestinationStatus{}, Schedules: []api.WorkloadScheduleStatus{}, Backups: []api.StoredWorkloadBackup{}}
	b.mu.Lock()
	defer b.mu.Unlock()
	out.Running = b.running
	if n := len(b.queue); n > 0 {
		out.Waiting = &n
	}
	on := model.BacksUpWorkloads(c)
	names, dir := map[string]string{}, b.directory(c)
	for _, p := range model.WorkloadDestinations(c) {
		s := api.WorkloadDestinationStatus{Name: p.Name, State: api.WorkloadDestinationStatusStateOff}
		if k := host(p); k != "" {
			s.HostKey = &k
		}
		names[bucket(p, dir)] = p.Name
		if on && !model.Bool(p.Disabled) {
			s.State = api.WorkloadDestinationStatusStateStarting
			if t := b.targets[bucket(p, dir)]; t != nil && !t.tried.IsZero() {
				s.Checked = &t.tried
				switch {
				case t.err != nil:
					s.State, s.Message = api.WorkloadDestinationStatusStateUnavailable, model.Ptr(sentence(t.err.Error()))
				case t.velero == "Unavailable":
					s.State, s.Message = api.WorkloadDestinationStatusStateUnavailable, model.Ptr("Velero cannot use it: "+t.why)
				case t.velero == "Available":
					s.State = api.WorkloadDestinationStatusStateAvailable
					if t.others && !slices.ContainsFunc(b.stored, func(x storedBackup) bool { return x.bucket == bucket(p, dir) }) {
						s.Message = model.Ptr("It also holds backups that were made with another password. Enter that one to see them")
					}
				}
			}
		}
		out.Destinations = append(out.Destinations, s)
	}
	schedules := map[string]string{}
	for _, x := range model.WorkloadSchedules(c) {
		id := identity(x.Uuid, x.Name)
		schedules[id] = x.Name
		s := api.WorkloadScheduleStatus{Name: x.Name}
		if r, ok := b.state.Runs[id]; ok {
			s.Last = &r.Time
			if r.Error != "" {
				s.Error = &r.Error
			}
		}
		if t := model.NextWorkloadBackup(c, x, now); !t.IsZero() {
			s.Next = &t
		}
		out.Schedules = append(out.Schedules, s)
	}
	for _, x := range b.stored {
		y := x.StoredWorkloadBackup
		y.Destination = names[x.bucket]
		if n := schedules[x.schedule]; n != "" {
			y.Schedule = n
		}
		y.Workloads = slices.Clone(y.Workloads)
		for i := range y.Workloads {
			a, m := lookup(c, y.Workloads[i].Name)
			there := a != nil && y.Workloads[i].Type == api.StoredWorkloadTypeContainer || m != nil && y.Workloads[i].Type == api.StoredWorkloadTypeVirtualMachine
			y.Workloads[i].Exists = &there
		}
		out.Backups = append(out.Backups, y)
	}
	return out
}

// Anew returns the settings of something for a copy next to it: nothing in them may be
// taken for what is there.
func Anew[T any](x T) (T, error) {
	var t any
	v, err := json.Marshal(x)
	if err == nil {
		err = json.Unmarshal(v, &t)
	}
	if err != nil {
		return x, err
	}
	var strip func(any)
	strip = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			delete(v, "uuid")
			for _, x := range v {
				strip(x)
			}
		case []any:
			for _, x := range v {
				strip(x)
			}
		}
	}
	strip(t)
	var out T
	if v, err = json.Marshal(t); err == nil {
		err = json.Unmarshal(v, &out)
	}
	return out, err
}
