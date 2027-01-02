// Package engine owns the configuration: the draft, the committed versions,
// and the change from one to the next.
package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/identity"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/nic"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/seal"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

// keepVersions is how many committed versions stay available.
const keepVersions = 200

// learnEvery must stay well below the time the kernel keeps a learned source.
const learnEvery = 2 * time.Second

// expireEvery is how long access can outlast its end.
const expireEvery = 5 * time.Second

// System is what the engine needs from the machine.
type System interface {
	Check(ctx context.Context, r render.Rendered) error
	Apply(ctx context.Context, r render.Rendered) error
	Rules(ctx context.Context, r render.Rendered) error
	ApplyFiles(ctx context.Context, r render.Rendered) error
	UpdateSets(ctx context.Context, script string) error
	// Elements returns the addresses in a set of the loaded rules.
	Elements(ctx context.Context, set string) ([]string, error)
}

// Follower is told about configurations. It must not call the engine.
type Follower interface {
	// Prepare runs before c is checked. It may only add what a check needs,
	// because c may still be refused. An error stops the commit.
	Prepare(c model.Config) error
	// Running runs after c came into force, also after going back.
	Running(c model.Config)
}

// Problems is returned when a draft cannot be committed.
type Problems []api.Problem

func (p Problems) Error() string {
	return fmt.Sprintf("the draft has %d problem(s) to fix first", len(p))
}

var (
	// ErrConflict is returned when the draft is not the one the caller saw.
	ErrConflict = errors.New("someone else changed the draft. Load it again and repeat your change")
	// ErrPending is returned while an earlier commit waits for confirmation.
	ErrPending = errors.New("an earlier commit is waiting for confirmation. Confirm it or go back first")
	// ErrNotPending is returned when nothing waits for confirmation.
	ErrNotPending = errors.New("no commit is waiting for confirmation")
	// ErrNoChanges is returned when the draft equals the running configuration.
	ErrNoChanges = errors.New("the draft has no changes")
	// ErrNoVersion is returned for a version that does not exist.
	ErrNoVersion = errors.New("there is no such version")
)

type pending struct {
	Previous int       `json:"previous"`
	Deadline time.Time `json:"deadline"`
}

type state struct {
	Current int      `json:"current"`
	Last    int      `json:"last"`
	Pending *pending `json:"pending,omitempty"`
	// Notice is something to tell the administrator, until the next commit.
	Notice string `json:"notice,omitempty"`
	// Draft goes with the current version, if draft.json has an older one.
	Draft *draft `json:"draft,omitempty"`
}

type draft struct {
	Revision int          `json:"revision"`
	Config   model.Config `json:"config"`
	// Known has the settings without hardware that a loaded configuration brought.
	Known []string `json:"known,omitempty"`
	// Erase has the uuids of deleted containers and virtual machines whose data goes
	// too, once the commit is confirmed.
	Erase []string `json:"erase,omitempty"`
}

type version struct {
	Version int          `json:"version"`
	Base    int          `json:"base"` // version it was made from
	Time    time.Time    `json:"time"`
	User    string       `json:"user"`
	Comment string       `json:"comment,omitempty"`
	Config  model.Config `json:"config"`
}

// Engine is safe for use by several goroutines.
type Engine struct {
	dir     string
	sys     System
	objects *objects.Manager
	key     *seal.Key
	// OnReturn runs after an unconfirmed commit was undone by itself.
	OnReturn func(version int)
	// Lacks lists what a configuration asks of hardware that this machine does
	// not have, and says nothing when it cannot tell. It must not call the
	// engine. Set it before Start.
	Lacks func(c model.Config) []api.Problem
	// Images has the pictures that the configuration names and that are not in it, so that a
	// backup has them too. Set it before Start. It may be nil.
	Images     Images
	identities *identity.Manager
	follow     []Follower

	mu      sync.Mutex
	state   state
	draft   draft
	running version
	timer   *time.Timer
	fault   string
	// onKeep changes the draft once a timed Change is confirmed.
	onKeep   func() *draft
	onRename []func(entries []model.Renamed) error
	// erase is what the commit that waits for confirmation deletes with its data.
	erase []Gone
	// linked says that the file lacked uuids when it was read.
	linked bool
	// undone are the names that came back because of a restart.
	undone []model.Renamed
}

// Open loads the stored configuration, creating the first version from first
// on a new firewall.
func Open(dir string, sys System, first func() model.Config, follow ...Follower) (*Engine, error) {
	e := &Engine{dir: dir, sys: sys, follow: follow, OnReturn: func(int) {}}
	e.identities = identity.New(e.objectsChanged)
	if err := os.MkdirAll(filepath.Join(dir, "versions"), 0o700); err != nil {
		return nil, err
	}
	var err error
	if e.key, err = seal.Load(e.path("secret.key")); err != nil {
		return nil, fmt.Errorf("reading the key for secrets: %w", err)
	}
	err = store.ReadJSON(e.path("state.json"), &e.state)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		v := version{Version: 1, Time: time.Now(), User: "system", Comment: "First start"}
		// A file copied here before the first start is used as it is.
		if c, err := e.readFile(); err == nil {
			if err := e.writeFile(c); err != nil {
				return nil, err
			}
			v.User, v.Comment, v.Config = "file", "Loaded from "+ConfigFile, c
		} else {
			v.Config = model.Clone(first())
			model.Link(model.Config{}, &v.Config)
		}
		e.state = state{Current: 1, Last: 1}
		if err := errors.Join(e.writeVersion(v), e.saveState()); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, fmt.Errorf("reading state: %w", err)
	}
	if p := e.state.Pending; p != nil {
		// Restarted before anyone confirmed: go back.
		slog.Warn("unconfirmed commit undone after restart", "version", e.state.Current)
		now, err1 := e.readVersion(e.state.Current)
		prev, err2 := e.readVersion(p.Previous)
		if err1 == nil && err2 == nil {
			e.undone = model.Renames(now.Config, prev.Config)
		}
		e.state.Current, e.state.Pending = p.Previous, nil
		if err := e.saveState(); err != nil {
			return nil, err
		}
	}
	if e.running, err = e.readVersion(e.state.Current); err != nil {
		return nil, fmt.Errorf("reading version %d: %w", e.state.Current, err)
	}
	if err := store.ReadJSON(e.path("draft.json"), &e.draft); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Error("draft is unreadable, starting from the running configuration", "error", err)
		}
		e.draft = draft{Revision: 1, Config: model.Clone(e.running.Config)}
	} else if d := e.state.Draft; d != nil && d.Revision > e.draft.Revision {
		e.takeDraft() // stopped between saving the state and the draft
	}
	e.state.Draft = nil
	model.Modernize(&e.draft.Config)
	if old, err := e.Stored(e.state.Current); err == nil && old.System.WebPort == nil && e.draft.Config.System.WebPort == nil {
		e.draft.Config.System.WebPort = e.running.Config.System.WebPort // see KeepWebPort
	}
	model.Link(e.running.Config, &e.draft.Config)
	e.objects = objects.New(e.path("objects.json"), e.objectsChanged)
	e.objects.Users = e.identities.Addresses
	e.objects.Rename(e.undone)
	if err := e.followFile(); err != nil {
		return nil, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	return e, nil
}

func (e *Engine) path(name string) string { return filepath.Join(e.dir, name) }

func (e *Engine) versionPath(n int) string {
	return e.path(fmt.Sprintf("versions/%06d.json", n))
}

func (e *Engine) writeVersion(v version) error { return store.WriteJSON(e.versionPath(v.Version), v) }

func (e *Engine) readVersion(n int) (version, error) {
	var v version
	err := store.ReadJSON(e.versionPath(n), &v)
	if errors.Is(err, fs.ErrNotExist) {
		return v, ErrNoVersion
	}
	model.Modernize(&v.Config)
	model.KeepWebPort(&v.Config)
	model.Identify(&v.Config)
	return v, err
}

// Stored returns version n as it was written, which can be the form of an
// earlier software.
func (e *Engine) Stored(n int) (model.Config, error) {
	var v version
	err := store.ReadJSON(e.versionPath(n), &v)
	model.Normalize(&v.Config)
	return v.Config, err
}

// RefreshSets works out again what the sets in the rules contain.
func (e *Engine) RefreshSets() { e.objectsChanged() }

func (e *Engine) saveState() error { return store.WriteJSON(e.path("state.json"), e.state) }

func (e *Engine) saveDraft(c model.Config) error { return e.saveDraftWith(c, e.draft.Known) }

// saveDraftWith saves c. Of known it keeps what is still in c.
func (e *Engine) saveDraftWith(c model.Config, known []string) error {
	next := draft{Revision: e.draft.Revision + 1, Config: model.Clone(c)}
	if len(known) > 0 {
		now := keysOf(e.lacks(c))
		next.Known = slices.DeleteFunc(slices.Clone(known), func(k string) bool { return !slices.Contains(now, k) })
	}
	for _, x := range gone(e.base(), c, e.draft.Erase) {
		next.Erase = append(next.Erase, x.UUID)
	}
	if err := store.WriteJSON(e.path("draft.json"), next); err != nil {
		return err
	}
	e.draft = next
	return nil
}

func (e *Engine) render(c model.Config) render.Rendered {
	c = e.effective(c)
	contents, here := e.resolve(c), e.place(c)
	r := render.Render(e.routed(here), contents)
	e.addVPNCertificate(here, &r)
	if offloadsIPsec() {
		render.OffloadIPsec(r.Files)
	}
	e.addOpenvpnCertificate(here, &r)
	e.addRadiusCertificate(here, &r)
	e.addTimeCertificate(here, &r)
	if model.Clustered(c) {
		r.Files[render.ClusterFile] = render.ClusterPlanFile(e.routed(c), contents)
	}
	for _, f := range e.follow {
		if s, ok := f.(Steerer); ok {
			*r.Steering = s.Steering(here)
		}
		if p, ok := f.(Placer); ok {
			p.Placed(c, &r)
		}
	}
	return r
}

// offloadsIPsec reports whether a network card here can encrypt IPsec.
func offloadsIPsec() bool {
	return slices.ContainsFunc(Ports(), func(p string) bool {
		f, err := nic.Features(p)
		x := f[nic.IPsecOffload]
		return err == nil && x.On
	})
}

// Steerer is a Follower that chooses between the lines of SD-WAN.
type Steerer interface {
	Steering(c model.Config) render.Steering
}

// Steering tells what SD-WAN chooses for a configuration now.
func (e *Engine) Steering(c model.Config) render.Steering {
	here := e.place(c)
	for _, f := range e.follow {
		if s, ok := f.(Steerer); ok {
			return s.Steering(here)
		}
	}
	return render.Steering{}
}

func (e *Engine) place(c model.Config) model.Config {
	for _, f := range e.follow {
		if p, ok := f.(Placer); ok {
			c = p.Place(c)
		}
	}
	return c
}

// Here returns the running configuration without what the other member of a
// cluster does now.
func (e *Engine) Here() model.Config {
	return e.place(e.Effective())
}

// Units names the units that run here.
func (e *Engine) Units() []string {
	c := e.Effective()
	r := render.Render(e.place(c), objects.Contents{})
	for _, f := range e.follow {
		if p, ok := f.(Placer); ok {
			p.Placed(c, &r)
		}
	}
	var out []string
	for _, u := range r.Units {
		out = append(out, u.Name)
	}
	return out
}

// OnRename calls f when entries get other names, before those come into force, and
// with the names exchanged if that is undone. It is for what keeps something about
// an entry under its name. Call it before Start.
func (e *Engine) OnRename(f func(entries []model.Renamed)) {
	e.OnMove(func(entries []model.Renamed) error { f(entries); return nil })
}

// OnMove is OnRename for what must not be missing under the new name. If f fails, the
// commit does too, and f is called again with the names exchanged.
func (e *Engine) OnMove(f func(entries []model.Renamed) error) { e.onRename = append(e.onRename, f) }

func (e *Engine) renamed(entries []model.Renamed) error {
	if len(entries) == 0 {
		return nil
	}
	var errs []error
	for _, f := range e.onRename {
		errs = append(errs, f(entries))
	}
	err := errors.Join(errs...)
	if err != nil {
		slog.Error("something did not move to its new name", "error", err)
	}
	return err
}

// Local is a Follower that gets the configuration as Here returns it, also when
// work moves between the members of a cluster.
type Local interface{ Local() }

// Entered is a Follower that also wants the configuration as people see it.
type Entered interface {
	// Entered gets the running configuration the way people see it, right after
	// Running got the effective one.
	Entered(c model.Config)
}

// Placer is a Follower that knows what this firewall does in a cluster.
type Placer interface {
	// Place returns c for this firewall. It must not change what c refers to.
	Place(c model.Config) model.Config
	// Placed takes away what the other member runs with the configuration c.
	Placed(c model.Config, r *render.Rendered)
}

// DownJudge is a Follower that knows which monitors are down.
type DownJudge interface{ Down(monitor string) bool }

// routed returns c with the gateways that are to be used now.
func (e *Engine) routed(c model.Config) model.Config {
	for _, f := range e.follow {
		j, ok := f.(DownJudge)
		if !ok {
			continue
		}
		swap := func(routes []api.Route) []api.Route {
			routes = slices.Clone(routes)
			for i, r := range routes {
				if m := model.Str(r.Monitor); m != "" && model.Str(r.BackupGateway) != "" && j.Down(m) {
					routes[i].Gateway, routes[i].BackupGateway = *r.BackupGateway, model.Ptr(r.Gateway)
				}
			}
			return routes
		}
		c.Routes = swap(c.Routes)
		if c.Vrfs != nil {
			vrfs := slices.Clone(*c.Vrfs)
			for i, x := range vrfs {
				if x.Routes != nil {
					vrfs[i].Routes = model.Ptr(swap(*x.Routes))
				}
			}
			c.Vrfs = &vrfs
		}
	}
	return c
}

// RoutesChanged puts in force what a Follower decided, such as the gateways that
// the monitors call for.
func (e *Engine) RoutesChanged() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.setFault(e.sys.ApplyFiles(context.Background(), e.render(e.running.Config)))
	c := e.effective(e.running.Config)
	for _, f := range e.follow {
		if _, ok := f.(Local); ok {
			f.Running(e.place(c))
		}
	}
}

// check prepares and judges a configuration without changing what is in force. It
// renders after that, because files such as certificates may be made only then.
func (e *Engine) check(ctx context.Context, c model.Config) (render.Rendered, error) {
	for _, f := range e.follow {
		if err := f.Prepare(e.effective(c)); err != nil {
			return render.Rendered{}, err
		}
	}
	r := e.render(c)
	return r, e.sys.Check(ctx, r)
}

// tell lets the followers know which configuration is in force now.
func (e *Engine) tell() {
	effective := e.effective(e.running.Config)
	for _, f := range e.follow {
		c := effective
		if _, ok := f.(Local); ok {
			c = e.place(c)
		}
		f.Running(c)
		if x, ok := f.(Entered); ok {
			x.Entered(e.running.Config)
		}
	}
}

// Rules loads only the firewall rules of the running configuration.
func (e *Engine) Rules(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.sys.Rules(ctx, e.render(e.running.Config))
}

// Start puts the running configuration in force and keeps objects up to date
// until ctx ends. A configuration that cannot be applied is reported in the
// status, so the firewall stays manageable.
func (e *Engine) Start(ctx context.Context) {
	e.mu.Lock()
	_ = e.renamed(e.undone)
	for _, f := range e.follow {
		if err := f.Prepare(e.effective(e.running.Config)); err != nil {
			slog.Error("preparing the running configuration failed", "error", err)
		}
	}
	e.objects.Define(e.effective(e.running.Config))
	e.setFault(e.sys.Apply(ctx, e.render(e.running.Config)))
	e.tell()
	e.settle(nil) // Open undid what was not confirmed
	e.mu.Unlock()
	go e.objects.Run(ctx)
	go e.learn(ctx)
	go e.expire(ctx)
}

// expire takes access away from users and VPN devices whose time has passed. It
// looks at the clock instead of waiting, because the clock can be set.
func (e *Engine) expire(ctx context.Context) {
	last := model.Expired(e.View())
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(expireEvery):
		}
		c := e.View()
		now := model.Expired(c)
		if slices.Equal(now, last) {
			continue
		}
		if e.Reapply(ctx) != nil {
			continue // the fault is in the status. Access must end, so try again
		}
		for _, x := range now {
			if !slices.Contains(last, x) {
				events.Publish("access-expired", x, "The time of the "+x+" is over. It has no access any more")
			}
		}
		last = now
	}
}

// learn moves the sources that policies picked up into their objects.
func (e *Engine) learn(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(learnEvery):
		}
		c, _ := e.Running()
		for _, p := range render.LearningPolicies(c) {
			ttl := time.Hour
			if p.AddSourceMinutes != nil {
				ttl = time.Duration(*p.AddSourceMinutes) * time.Minute
			}
			var found []string
			var errs []error
			for _, v4 := range []bool{true, false} {
				l, err := e.sys.Elements(ctx, render.LearnSet(v4, p.Name))
				found, errs = append(found, l...), append(errs, err)
			}
			errs = append(errs, e.objects.Learn(*p.AddSourceTo, found, ttl))
			if err := errors.Join(errs...); err != nil && ctx.Err() == nil {
				slog.Warn("cannot remember sources", "policy", p.Name, "error", err)
			}
		}
	}
}

func (e *Engine) setFault(err error) {
	e.fault = ""
	if err != nil {
		e.fault = err.Error()
		slog.Error("running configuration is not fully applied", "error", err)
	}
}

// Reapply loads the rules again, such as after a network port appeared.
func (e *Engine) Reapply(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	err := e.sys.Apply(ctx, e.render(e.running.Config))
	e.setFault(err)
	return err
}

func (e *Engine) objectsChanged() {
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx := context.Background()
	c := e.effective(e.running.Config)
	contents := e.resolve(c)
	err := e.sys.UpdateSets(ctx, render.UpdateSets(c, contents))
	if err == nil && render.FilesUseObjects(c) {
		err = e.sys.ApplyFiles(ctx, e.render(c))
	}
	e.setFault(err)
}

// Objects gives access to the contents of address objects.
func (e *Engine) Objects() *objects.Manager { return e.objects }

// Notice is something to tell the administrator, or nothing.
func (e *Engine) Notice() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.Notice
}

// Fault says why the running configuration is not in force, or is empty.
func (e *Engine) Fault() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.fault
}

// Running returns the configuration in force.
func (e *Engine) Running() (model.Config, api.Version) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return model.Clone(e.running.Config), e.info(e.running)
}

func (e *Engine) info(v version) api.Version {
	out := api.Version{Version: v.Version, Time: v.Time, User: v.User, Current: v.Version == e.state.Current}
	if v.Comment != "" {
		out.Comment = &v.Comment
	}
	if out.Current && e.state.Pending != nil {
		out.ConfirmBy = &e.state.Pending.Deadline
	}
	return out
}

func (e *Engine) view() api.Draft {
	refused, missing := e.judge(e.draft.Config, e.draft.Known)
	var erase *[]string
	for _, x := range gone(e.base(), e.draft.Config, e.draft.Erase) {
		erase = model.Ptr(append(model.List(erase), x.Name))
	}
	return api.Draft{
		Revision: e.draft.Revision,
		Config:   model.MaskSecrets(e.draft.Config),
		Changes:  model.Diff(e.running.Config, e.draft.Config),
		Problems: append(model.Validate(e.draft.Config), refused...),
		Missing:  some(missing),

		ServerZones: model.ServerZones(e.draft.Config),
		DeleteData:  erase,
	}
}

// Draft returns the draft with its changes and problems.
func (e *Engine) Draft() api.Draft {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.view()
}

// DraftConfig returns the draft with its secrets, for use inside the service.
func (e *Engine) DraftConfig() model.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return model.Clone(e.draft.Config)
}

// SetDraft replaces the draft if it still has the given revision.
func (e *Engine) SetDraft(revision int, c model.Config, guards ...Guard) (api.Draft, error) {
	return e.setDraft(revision, c, false, nil, guards...)
}

// setDraft is SetDraft. What a loaded configuration asks of missing hardware may stay.
func (e *Engine) setDraft(revision int, c model.Config, loaded bool, erase *[]string, guards ...Guard) (api.Draft, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if revision != e.draft.Revision {
		return api.Draft{}, ErrConflict
	}
	c = model.Clone(c)
	model.RestoreSecrets(&c, model.Link(e.draft.Config, &c))
	// A configuration file loaded on the command line has sealed secrets.
	t, err := conf.ToTree(c)
	if err != nil {
		return api.Draft{}, err
	}
	if c, err = e.fromTree(t); err != nil {
		return api.Draft{}, Problems{{Path: []string{"interfaces"}, Message: err.Error()}}
	}
	model.Link(e.draft.Config, &c) // what came from parts of earlier versions
	model.MakeSecrets(&c)
	if _, err := hashPasswords(&c); err != nil {
		return api.Draft{}, err
	}
	if err := ask(guards, e.draft.Config, c); err != nil {
		return api.Draft{}, err
	}
	known, marks := e.draft.Known, e.draft.Erase
	if loaded {
		// Nobody was asked about the data of what this configuration does not have.
		known, e.draft.Erase = keysOf(e.lacks(c)), nil
	}
	if erase != nil {
		e.draft.Erase = e.marked(c, *erase)
	}
	if err := e.saveDraftWith(c, known); err != nil {
		e.draft.Erase = marks
		return api.Draft{}, err
	}
	return e.view(), nil
}

// RawDraft returns the draft with its secrets.
func (e *Engine) RawDraft() model.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return model.Clone(e.draft.Config)
}

// Discard makes the draft equal to the running configuration.
func (e *Engine) Discard() (api.Draft, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.saveDraft(e.running.Config); err != nil {
		return api.Draft{}, err
	}
	return e.view(), nil
}

// Loader is a Follower that keeps parts of the configuration from going back
// with an earlier version.
type Loader interface {
	// Loaded returns what to put in the draft for version n, which has c.
	Loaded(n int, c, running model.Config) (model.Config, error)
}

// earlier returns what the firewall would use after going back to version n.
// Users keep the passwords, second factors, tokens and SSH keys they have now.
func (e *Engine) earlier(n int) (model.Config, error) {
	v, err := e.readVersion(n)
	if err != nil {
		return v.Config, err
	}
	model.CopyCredentials(&v.Config, e.running.Config)
	for _, f := range e.follow {
		if l, ok := f.(Loader); ok {
			if v.Config, err = l.Loaded(n, v.Config, e.running.Config); err != nil {
				return v.Config, err
			}
		}
	}
	return v.Config, nil
}

// Load copies a committed version into the draft.
func (e *Engine) Load(n int, guards ...Guard) (api.Draft, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.earlier(n)
	if err != nil {
		return api.Draft{}, err
	}
	if err := ask(guards, e.draft.Config, c); err != nil {
		return api.Draft{}, err
	}
	e.draft.Erase = nil // nobody was asked about the data of what this version lacks
	if err := e.saveDraftWith(c, keysOf(e.lacks(c))); err != nil {
		return api.Draft{}, err
	}
	return e.view(), nil
}

// Restore commits an earlier version again. It replaces the draft, which must
// still have the given revision, but only if the commit works.
func (e *Engine) Restore(ctx context.Context, user string, n, revision int, comment string, confirm time.Duration, guards ...Guard) (api.Version, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	none := api.Version{}
	if revision != e.draft.Revision {
		return none, ErrConflict
	}
	if e.state.Pending != nil {
		return none, ErrPending
	}
	c, err := e.earlier(n)
	if err != nil {
		return none, err
	}
	if p := model.Validate(c); len(p) > 0 {
		return none, Problems(p)
	}
	if e.fault == "" && len(model.Diff(e.running.Config, c)) == 0 {
		return none, ErrNoChanges
	}
	if err := ask(guards, e.running.Config, c); err != nil {
		return none, err
	}
	if comment == "" {
		comment = fmt.Sprintf("Back to version %d", n)
	}
	v, err := e.commit(ctx, user, comment, c, confirm, &draft{Revision: e.draft.Revision + 1, Config: model.Clone(c)})
	if err == nil {
		e.takeDraft()
		if confirm == 0 {
			e.settle(nil)
		}
	}
	return v, err
}

// Commit makes the draft the running configuration. With confirm above zero,
// the previous version returns after that time unless Confirm is called.
func (e *Engine) Commit(ctx context.Context, user string, revision int, comment string, confirm time.Duration, guards ...Guard) (api.Version, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	none := api.Version{}
	if revision != e.draft.Revision {
		return none, ErrConflict
	}
	if e.state.Pending != nil {
		return none, ErrPending
	}
	refused, _ := e.judge(e.draft.Config, e.draft.Known)
	if p := append(model.Validate(e.draft.Config), refused...); len(p) > 0 {
		return none, Problems(p)
	}
	if e.fault == "" && len(model.Diff(e.running.Config, e.draft.Config)) == 0 {
		return none, ErrNoChanges
	}
	if err := ask(guards, e.running.Config, e.draft.Config); err != nil {
		return none, err
	}
	l := gone(e.running.Config, e.draft.Config, e.draft.Erase)
	v, err := e.commit(ctx, user, comment, e.draft.Config, confirm, nil)
	if err == nil && confirm > 0 {
		e.erase = l
	} else if err == nil {
		e.settle(l)
	}
	return v, err
}

// Change commits what change does to the running configuration, without the
// other edits in the draft. The draft gets the same change. With confirm above
// zero, both happen as in Commit, and the draft follows once it is confirmed.
func (e *Engine) Change(ctx context.Context, user, comment string, confirm time.Duration, change func(c *model.Config) error) (api.Version, error) {
	return e.change(ctx, user, comment, confirm, true, change)
}

func (e *Engine) change(ctx context.Context, user, comment string, confirm time.Duration, judged bool, change func(c *model.Config) error) (api.Version, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	none := api.Version{}
	if e.state.Pending != nil {
		return none, ErrPending
	}
	next := model.Clone(e.running.Config)
	if err := change(&next); err != nil {
		return none, err
	}
	model.Modernize(&next)
	model.Link(e.running.Config, &next)
	p := model.Validate(next)
	if judged {
		refused, _ := e.judge(next, nil)
		p = append(p, refused...)
	}
	if len(p) > 0 {
		return none, Problems(p)
	}
	// The central server can say that an entry here is one of its own. Without that, a
	// new name there would be another entry here.
	if len(model.Diff(e.running.Config, next)) == 0 && (judged || model.SameIDs(e.running.Config, next)) {
		return none, ErrNoChanges
	}
	before := e.running.Config
	follow := func() *draft {
		d, err := inDraft(before, next, e.draft.Config, change)
		if err != nil {
			slog.Error("the draft did not get a change of the running configuration", "comment", comment, "error", err)
			return nil
		}
		return &draft{Revision: e.draft.Revision + 1, Config: d, Known: e.draft.Known, Erase: e.draft.Erase}
	}
	if confirm > 0 {
		v, err := e.commit(ctx, user, comment, next, confirm, nil)
		if err == nil {
			e.onKeep = follow
		}
		return v, err
	}
	v, err := e.commit(ctx, user, comment, next, 0, follow())
	if err == nil {
		e.takeDraft()
		e.settle(nil)
	}
	return v, err
}

// inDraft makes change in the configuration d as it does in running. change looks for
// entries by their names in running, so they have those names meanwhile. What is new
// is the same entry as in next, which is running after the change.
func inDraft(running, next, d model.Config, change func(c *model.Config) error) (model.Config, error) {
	given := model.Renames(running, d)
	to, back := model.Meanwhile(d, given)
	known, ok := model.Rename(d, to)
	if !ok {
		known, back = model.Clone(d), nil
	}
	if err := change(&known); err != nil {
		return d, err
	}
	model.Modernize(&known)
	model.Adopt(&known, d, next)
	model.Link(d, &known)
	if out, ok := model.Rename(known, back); ok {
		return out, nil
	}
	return known, nil
}

// takeDraft uses the draft that was saved together with the state. Should
// writing fail or the power go here, Open finds it in the state.
func (e *Engine) takeDraft() {
	if e.state.Draft == nil {
		return
	}
	e.draft, e.state.Draft = *e.state.Draft, nil
	if err := store.WriteJSON(e.path("draft.json"), e.draft); err != nil {
		slog.Error("saving the draft", "error", err)
	}
}

// commit puts c in force as a new version. The draft d, if any, is saved with it.
func (e *Engine) commit(ctx context.Context, user, comment string, c model.Config, confirm time.Duration, d *draft) (api.Version, error) {
	none := api.Version{}
	next := version{
		Version: e.state.Last + 1, Base: e.running.Version, Time: time.Now(),
		User: user, Comment: comment, Config: model.Clone(c),
	}
	// A client that goes away must not stop a commit halfway.
	ctx = context.WithoutCancel(ctx)
	// What was learned about an entry goes with it to its new name. The rules
	// below are made from it.
	given := model.Renames(e.running.Config, next.Config)
	restore := e.objects.Keep()
	e.objects.Rename(given)
	done := false
	defer func() {
		if !done {
			restore()
		}
	}()
	r, err := e.check(ctx, next.Config)
	if err != nil {
		return none, fmt.Errorf("the system refused the configuration, nothing was changed: %w", err)
	}
	if err := e.writeVersion(next); err != nil {
		return none, err
	}
	e.onKeep, e.erase = nil, nil
	oldState, oldRunning := e.state, e.running
	e.state = state{Current: next.Version, Last: next.Version, Draft: d}
	if confirm > 0 {
		e.state.Pending = &pending{Previous: oldRunning.Version, Deadline: time.Now().Add(confirm)}
	}
	// The file has only confirmed changes. It is written before the state: the
	// other way round, a crash in between would look like an edited file.
	if confirm == 0 {
		if err := e.writeFile(next.Config); err != nil {
			e.state = oldState
			return none, err
		}
	}
	// Saved before applying: after a crash halfway, a timed commit is undone.
	if err := e.saveState(); err != nil {
		e.state = oldState
		return none, errors.Join(err, e.writeFile(oldRunning.Config))
	}
	e.running, done = next, true
	err = e.renamed(given)
	e.objects.Define(e.effective(next.Config))
	if err == nil {
		err = e.sys.Apply(ctx, r)
	}
	if err != nil {
		slog.Error("commit failed, returning to the previous version", "error", err)
		_ = e.renamed(model.Back(given))
		restore()
		e.state = state{Current: oldRunning.Version, Last: next.Version}
		e.running = oldRunning
		e.objects.Define(e.effective(oldRunning.Config))
		e.setFault(e.sys.Apply(ctx, e.render(oldRunning.Config)))
		return none, errors.Join(fmt.Errorf("applying failed, the previous version is back: %w", err), e.writeFile(oldRunning.Config), e.saveState())
	}
	e.fault = ""
	e.tell()
	if confirm > 0 {
		e.arm(next.Version, confirm)
	}
	e.prune()
	slog.Info("committed", "version", next.Version, "user", user, "confirm", confirm)
	return e.info(next), nil
}

func (e *Engine) arm(n int, after time.Duration) {
	e.timer = time.AfterFunc(after, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.state.Pending != nil && e.state.Current == n {
			slog.Warn("commit was not confirmed in time", "version", n)
			if err := e.goBack(context.Background()); err != nil {
				slog.Error("going back failed", "error", err)
			}
			go e.OnReturn(e.state.Current)
		}
	})
}

// goBack returns to the version before an unconfirmed commit.
func (e *Engine) goBack(ctx context.Context) error {
	prev, err := e.readVersion(e.state.Pending.Previous)
	if err != nil {
		return err
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	e.erase = nil
	e.state.Current, e.state.Pending = prev.Version, nil
	given := model.Renames(e.running.Config, prev.Config)
	e.objects.Rename(given)
	_ = e.renamed(given) // logged, and there is nothing else to return to
	e.running = prev
	serr := e.saveState()
	e.objects.Define(e.effective(prev.Config))
	e.setFault(e.sys.Apply(ctx, e.render(prev.Config)))
	e.tell()
	e.settle(nil)
	return serr
}

// Confirm keeps a commit that waits for confirmation.
func (e *Engine) Confirm(guards ...Guard) (api.Version, error) { return e.ConfirmVersion(0, guards...) }

// ConfirmVersion is Confirm, but only if version n is the one that waits.
func (e *Engine) ConfirmVersion(n int, guards ...Guard) (api.Version, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.Pending == nil || n != 0 && n != e.state.Current {
		return api.Version{}, ErrNotPending
	}
	if len(guards) > 0 {
		prev, err := e.readVersion(e.state.Pending.Previous)
		if err != nil {
			return api.Version{}, err
		}
		for _, g := range guards {
			if err := g(prev.Config, e.running.Config); err != nil {
				return api.Version{}, err
			}
		}
	}
	if err := e.writeFile(e.running.Config); err != nil {
		return api.Version{}, err
	}
	// Whoever changed their mind since the commit has the data stay.
	l := slices.DeleteFunc(slices.Clone(e.erase), func(x Gone) bool {
		return !slices.Contains(e.draft.Erase, x.UUID) || slices.ContainsFunc(workloads(e.draft.Config), func(y Gone) bool { return y.UUID == x.UUID })
	})
	old := e.state
	e.state.Pending = nil
	if e.onKeep != nil {
		e.state.Draft = e.onKeep()
	}
	if err := e.saveState(); err != nil {
		e.state = old
		return api.Version{}, err
	}
	e.timer.Stop()
	e.onKeep, e.erase = nil, nil
	e.takeDraft()
	e.settle(l)
	return e.info(e.running), nil
}

// Cancel returns to the previous version without waiting for the deadline. That
// is a change like any other, so the guards decide about it too.
func (e *Engine) Cancel(ctx context.Context, guards ...Guard) (api.Version, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.Pending == nil {
		return api.Version{}, ErrNotPending
	}
	if len(guards) > 0 {
		prev, err := e.readVersion(e.state.Pending.Previous)
		if err != nil {
			return api.Version{}, err
		}
		for _, g := range guards {
			if err := g(e.running.Config, prev.Config); err != nil {
				return api.Version{}, err
			}
		}
	}
	if err := e.goBack(context.WithoutCancel(ctx)); err != nil {
		return api.Version{}, err
	}
	return e.info(e.running), nil
}

func (e *Engine) versions() []int {
	es, _ := os.ReadDir(e.path("versions"))
	var out []int
	for _, d := range es {
		if n, err := strconv.Atoi(strings.TrimSuffix(d.Name(), ".json")); err == nil {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func (e *Engine) prune() {
	all := e.versions()
	for _, n := range all[:max(0, len(all)-keepVersions)] {
		if n != e.state.Current && (e.state.Pending == nil || n != e.state.Pending.Previous) {
			_ = os.Remove(e.versionPath(n))
		}
	}
}

// History lists the committed versions, newest first.
func (e *Engine) History() ([]api.Version, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []api.Version{}
	for _, n := range slices.Backward(e.versions()) {
		v, err := e.readVersion(n)
		if err != nil {
			slog.Warn("version is unreadable", "version", n, "error", err)
			continue
		}
		out = append(out, e.info(v))
	}
	return out, nil
}

// Step is a committed version with what it changed.
type Step struct {
	Info api.Version
	// Base is the version that was in force before. It is not always the number
	// before this one, because a version that nobody confirmed stays in the list.
	Base    int
	Changes []api.Change
}

// Since lists the newest versions after version n, the oldest first. It waits for a
// commit that is going on, so what that commit breaks never looks older than it.
func (e *Engine) Since(n int) []Step {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.Last <= n {
		return nil
	}
	var out []Step
	all := e.versions()
	for _, x := range all[max(0, len(all)-20):] {
		if x <= n {
			continue
		}
		v, err := e.readVersion(x)
		if err != nil {
			slog.Warn("version is unreadable", "version", x, "error", err)
			continue
		}
		s := Step{Info: e.info(v), Base: v.Base}
		if base, err := e.readVersion(v.Base); err == nil {
			s.Changes = model.Diff(base.Config, v.Config)
		}
		out = append(out, s)
	}
	return out
}

// Version returns one committed version, its difference from the version it was
// made from, and what going back to it would change now.
func (e *Engine) Version(n int) (api.VersionDetail, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, err := e.readVersion(n)
	if err != nil {
		return api.VersionDetail{}, err
	}
	d := api.VersionDetail{Info: e.info(v), Config: model.MaskSecrets(v.Config), Changes: []api.Change{}}
	if base, err := e.readVersion(v.Base); err == nil {
		d.Changes = model.Diff(base.Config, v.Config)
	}
	if !d.Info.Current {
		c, err := e.earlier(n)
		if err != nil {
			return api.VersionDetail{}, err
		}
		d.Restore = &api.RestorePreview{Changes: model.Diff(e.running.Config, c), Problems: model.Validate(c), Missing: some(e.lacks(c))}
	}
	return d, nil
}
