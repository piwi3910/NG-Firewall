package cluster

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/azrtydxb/Kuvryn-Guard/internal/behaviour"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/central"
	"github.com/azrtydxb/Kuvryn-Guard/internal/certs"
	"github.com/azrtydxb/Kuvryn-Guard/internal/conf"
	"github.com/azrtydxb/Kuvryn-Guard/internal/decoy"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/guests"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/monitor"
	"github.com/azrtydxb/Kuvryn-Guard/internal/peer"
	"github.com/azrtydxb/Kuvryn-Guard/internal/quarantine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/review"
	"github.com/azrtydxb/Kuvryn-Guard/internal/schema"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	keyFile    = "cluster.key"
	stampFile  = "cluster-sync.json"
	erasedFile = "cluster-erased.json"
	// erasures is how many deletions a member that was away can catch up with.
	erasures   = 500
	leasesFile = "cluster-leases"
	// WebCertificate is the certificate the firewall made itself. Both members
	// show the same one, so browsers ask only once whether to trust it.
	WebCertificate = "web.pem"

	watchEvery = 250 * time.Millisecond
	talkEvery  = 2 * time.Second
	// lostAfter is when the control service of the other member counts as away.
	lostAfter = 3 * talkEvery
)

var (
	// ErrNone is returned on a firewall without a cluster.
	ErrNone = errors.New("this firewall is not in a cluster")
	// ErrAway is returned when the other member is needed and does not answer.
	ErrAway = errors.New("the other member does not answer. Check that it is on and that the cable is connected")
)

// stamp tells which of two configurations is newer. Each change counts one up.
type stamp struct {
	Count  int    `json:"count"`
	Digest string `json:"digest"` // of the configuration
}

// Manager is the part of the control service that works with the other member.
type Manager struct {
	Certificates *certs.Manager
	Central      *central.Manager
	Monitors     *monitor.Manager
	Guests       *guests.Manager
	Quarantine   *quarantine.Manager
	Honeypot     *decoy.Manager
	Behaviour    *behaviour.Manager
	Usage        *review.Usage
	// Taken has what to do after a shared file changed, by its name.
	Taken map[string]func()
	// Restart starts the DHCP server again after its leases changed.
	Restart func(ctx context.Context) error
	// NewWebCertificate runs after WebCertificate changed.
	NewWebCertificate func()
	// Trial says whether this member runs a new version on trial.
	Trial func() bool

	dir, run, software string
	engine             *engine.Engine
	certDir            string
	leases             string
	id                 func() (*peer.Identity, error)
	wake               chan struct{}
	// address says where a member answers.
	address func(member int) string

	// applying is held while the configuration and its stamp change together.
	applying sync.Mutex

	mu       sync.Mutex
	c        api.Cluster
	state    *State // nil until the failover service told us
	stateAge time.Time
	refused  string // why the configuration of the other member is not here
	invite   *invitation
	other    otherMember
}

// otherMember is what we know about the control service of the other member.
type otherMember struct {
	last  time.Time
	hello hello
	away  bool // the administrator was told
}

// New makes a manager that keeps its files in dir, and finds what the failover
// service writes in run. certDir has the certificates.
func New(dir, run, software, certDir string) *Manager {
	return &Manager{
		dir: dir, run: run, software: software, certDir: certDir, leases: render.LeaseFile, wake: make(chan struct{}, 1),
		id:      sync.OnceValues(func() (*peer.Identity, error) { return peer.Load(filepath.Join(dir, keyFile)) }),
		address: func(i int) string { return net.JoinHostPort(link4(i).String(), port(model.ClusterSyncPort)) },
		Restart: func(context.Context) error { return nil }, NewWebCertificate: func() {},
	}
}

// KeyFile is where the failover service finds the key of this member.
func KeyFile(dir string) string { return filepath.Join(dir, keyFile) }

func (m *Manager) path(name string) string { return filepath.Join(m.dir, name) }

// Attach gives the engine, which is made after its followers.
func (m *Manager) Attach(e *engine.Engine) {
	m.engine = e
	m.mu.Lock()
	defer m.mu.Unlock()
	m.c = model.Cluster(e.View())
	// The failover service goes on while the control service restarts.
	var s State
	if len(model.List(m.c.Members)) > 0 && store.ReadJSON(filepath.Join(m.run, stateFile), &s) == nil {
		m.state = &s
	}
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(model.Config) error { return nil }

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.c = model.Cluster(c)
	m.mu.Unlock()
	m.kick()
}

func (m *Manager) kick() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Loaded is part of engine.Loader. An earlier version does not change who is in
// the cluster.
func (m *Manager) Loaded(_ int, c, running model.Config) (model.Config, error) {
	c.Cluster = model.Clone(running).Cluster
	return c, nil
}

// serves reports whether this firewall has an interface now, with c in force.
func (m *Manager) serves(c model.Config, iface string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == nil {
		// The first member goes on working while the failover service starts.
		return len(model.List(model.Cluster(c).Members)) < 2
	}
	return !model.Clustered(c) || slices.Contains(m.state.Serves, iface)
}

// Leads reports whether this firewall does what only one of the members may
// do, such as requesting certificates. It is the one with the first share.
func (m *Manager) Leads() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(model.List(m.c.Members)) == 0 {
		return true
	}
	return m.state != nil && len(m.state.Holds) > 0 && m.state.Holds[0]
}

// MayRestart reports whether this member can restart into another version now.
// The other one does the work meanwhile, so it must be there, and the member
// that leads waits until the other one has proven the version.
func (m *Manager) MayRestart(version string) bool {
	m.mu.Lock()
	alone := len(model.List(m.c.Members)) < 2
	there := m.state != nil && m.state.Other && !m.state.OtherStandby && time.Since(m.other.last) < lostAfter
	h := m.other.hello
	m.mu.Unlock()
	return alone || there && !h.Trial && (!m.Leads() || h.Software == version)
}

// Active reports whether this firewall does the work for an interface. Without
// an interface it is work that only one of the members may do.
func (m *Manager) Active(iface string) bool {
	if iface == "" {
		return m.Leads()
	}
	m.mu.Lock()
	x := m.c
	m.mu.Unlock()
	return m.serves(model.Config{Cluster: &x}, iface)
}

// Place is part of engine.Placer. It takes away what would disturb the other
// member, such as asking a provider for the same address or having a container
// with the same address in the same network.
func (m *Manager) Place(c model.Config) model.Config {
	if !model.Clustered(c) {
		return c
	}
	c.Interfaces = slices.Clone(c.Interfaces)
	for n, i := range c.Interfaces {
		if m.serves(c, i.Name) {
			continue
		}
		if i.Mode == api.InterfaceModeDhcp {
			c.Interfaces[n].Mode = api.InterfaceModeStatic
		}
		if i.Type != api.InterfaceTypePppoe {
			c.Interfaces[n].RequestPrefix = nil
			if model.SetsIPv6(i) && model.LearnsIPv6(i) {
				c.Interfaces[n].Ipv6Mode = model.Ptr(api.InterfaceIpv6ModeLinkLocal)
			}
		}
	}
	away := func(iface string) bool { return !m.serves(c, iface) }
	if c.Containers != nil {
		c.Containers = model.Ptr(slices.DeleteFunc(slices.Clone(*c.Containers), func(x api.Container) bool { return away(x.Interface) }))
	}
	if c.VirtualMachines != nil {
		c.VirtualMachines = model.Ptr(slices.DeleteFunc(slices.Clone(*c.VirtualMachines), func(x api.VirtualMachine) bool { return away(x.Interface) }))
	}
	if c.DynamicDns != nil {
		c.DynamicDns = model.Ptr(slices.DeleteFunc(slices.Clone(*c.DynamicDns), func(x api.DynamicDns) bool { return away(x.Interface) }))
	}
	if c.Mdns != nil {
		d := *c.Mdns
		d.Interfaces = model.Ptr(slices.DeleteFunc(slices.Clone(model.List(d.Interfaces)), away))
		c.Mdns = &d
	}
	return c
}

// Placed is part of engine.Placer.
func (m *Manager) Placed(c model.Config, r *render.Rendered) {
	if !model.Clustered(c) {
		return
	}
	leads := m.Leads()
	r.Units = slices.DeleteFunc(r.Units, func(u render.Unit) bool {
		return u.Interface != "" && !m.serves(c, u.Interface) || u.Leader && !leads
	})
	for _, i := range model.WithOverlay(c).Interfaces {
		if !m.serves(c, i.Name) {
			r.Without(i.Name)
		}
	}
}

// member returns the numbers of this member and the other one, or -1.
func member(c api.Cluster, key string) (self, other int) {
	self, other = -1, -1
	for n, x := range model.List(c.Members) {
		if model.Str(x.Key) == key {
			self = n
		} else {
			other = n
		}
	}
	return self, other
}

func (m *Manager) cluster() api.Cluster {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.c
}

// Run works with the other member until ctx ends. Without a cluster it waits.
func (m *Manager) Run(ctx context.Context) {
	var stop func()
	var talked time.Time
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	busy := make(chan struct{}, 1)
	for {
		on := len(model.List(m.cluster().Members)) > 0
		if on && stop == nil {
			var err error
			if stop, err = m.listen(ctx); err != nil {
				slog.Error("the other member cannot connect", "error", err)
			}
		} else if !on && stop != nil {
			stop()
			stop = nil
			m.mu.Lock()
			m.state, m.stateAge, m.other, m.refused = nil, time.Time{}, otherMember{}, ""
			m.mu.Unlock()
			_ = os.Remove(m.path(stampFile))
			_ = os.Remove(filepath.Join(m.run, stateFile))
			m.roles()
		}
		var tick <-chan time.Time
		if on {
			m.watch(ctx)
			tick = time.After(watchEvery)
		}
		kicked := false
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
			kicked = true
		case <-tick:
		}
		if on && (kicked || time.Since(talked) > talkEvery) {
			select {
			case busy <- struct{}{}: // a slow answer must not delay a takeover
				talked = time.Now()
				go func() {
					m.talk(ctx)
					<-busy
				}()
			default:
			}
		}
	}
}

// roles tells other parts that this firewall may have to do more or less.
func (m *Manager) roles() {
	if m.Central != nil {
		m.Central.Kick()
	}
	if m.Certificates != nil {
		m.Certificates.Wake()
	}
}

// watch follows the failover service.
func (m *Manager) watch(ctx context.Context) {
	f := filepath.Join(m.run, stateFile)
	st, err := os.Stat(f)
	if err != nil {
		return
	}
	m.mu.Lock()
	same := st.ModTime().Equal(m.stateAge)
	m.mu.Unlock()
	if same {
		return
	}
	var s State
	if err := store.ReadJSON(f, &s); err != nil {
		slog.Error("the state of the cluster is not readable", "error", err)
		return
	}
	m.mu.Lock()
	old := m.state
	m.state, m.stateAge = &s, st.ModTime()
	name := m.nameOf(s.Self)
	m.mu.Unlock()
	first := old == nil
	if first {
		old = &State{}
	}
	if first || !slices.Equal(old.Serves, s.Serves) {
		m.takeLeases(ctx, old.Serves, s.Serves)
		m.engine.RoutesChanged()
		m.roles()
		text := "The member " + name + " serves nothing now"
		if len(s.Serves) > 0 {
			text = fmt.Sprintf("The member %s now serves %s", name, strings.Join(s.Serves, ", "))
		}
		events.Publish("cluster-work", name, text)
	}
	if news := slices.DeleteFunc(slices.Clone(s.Failed), func(p string) bool { return slices.Contains(old.Failed, p) }); len(news) > 0 {
		events.Publish("cluster-port", name, fmt.Sprintf("The member %s has no connection on %s", name, strings.Join(news, ", ")))
	}
	if s.Self < 0 && old.Self >= 0 && len(old.Holds) > 0 {
		events.Publish("cluster-removed", "cluster", "This firewall was removed from the cluster")
	}
}

// nameOf returns the name of a member. The mutex must be held.
func (m *Manager) nameOf(i int) string {
	if ms := model.List(m.c.Members); i >= 0 && i < len(ms) {
		return ms[i].Name
	}
	return "this firewall"
}

// ---- the same configuration on both ----

func digest(c model.Config) string {
	t, err := conf.ToTree(c)
	if err != nil {
		panic(err)
	}
	// A member with earlier software does not have them.
	schema.TakeIDs(schema.Root, t)
	j, err := json.Marshal(t)
	if err != nil {
		panic(err)
	}
	return hash(j)
}

func hash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

// current returns the stamp of the configuration in force. A change that came
// from this member counts one up. What waits for confirmation does not count.
// The caller holds applying.
func (m *Manager) current() (stamp, model.Config, api.Version) {
	var s stamp
	_ = store.ReadJSON(m.path(stampFile), &s)
	c, v := m.engine.Running()
	if v.ConfirmBy != nil {
		return s, c, v
	}
	if d := digest(c); d != s.Digest {
		s = stamp{s.Count + 1, d}
		m.note(s)
	}
	return s, c, v
}

func (m *Manager) note(s stamp) {
	if err := store.WriteJSON(m.path(stampFile), s); err != nil {
		slog.Error("cannot store the state of the cluster", "error", err)
	}
}

// newer reports whether a, from member i, wins over b. After both changed
// something while they were apart, the one with more changes wins, and then the
// first member.
func newer(a stamp, i int, b stamp) bool {
	return a.Digest != b.Digest && (a.Count > b.Count || a.Count == b.Count && i == 0)
}

type configuration struct {
	Stamp   stamp        `json:"stamp"`
	From    int          `json:"from"`
	Comment string       `json:"comment"`
	Config  model.Config `json:"config"`
	// Erased has the uuids of containers and virtual machines that were deleted with
	// their data. Each member has data of its own.
	Erased []string `json:"erased,omitempty"`
}

// erased reads the deletions that the other member has to follow.
func (m *Manager) erased() []string {
	var l []string
	_ = store.ReadJSON(m.path(erasedFile), &l) // missing before the first one
	return l
}

// Erase is part of engine.Eraser. Only the uuid of something that is gone for good is
// kept, and it never comes back under another name.
func (m *Manager) Erase(gone []engine.Gone) {
	l := m.erased()
	for _, x := range gone {
		if !slices.Contains(l, x.UUID) {
			l = append(l, x.UUID)
		}
	}
	if err := store.WriteJSON(m.path(erasedFile), l[max(0, len(l)-erasures):]); err != nil {
		slog.Error("the other member of a cluster will keep the data of what was deleted", "error", err)
	}
}

// follows finds what in has deleted with its data and c, which runs here, still has.
func follows(c model.Config, in configuration) []engine.Gone {
	var out []engine.Gone
	left := map[string]bool{}
	for _, x := range model.Containers(in.Config) {
		left[model.Str(x.Uuid)] = true
	}
	for _, x := range model.Machines(in.Config) {
		left[model.Str(x.Uuid)] = true
	}
	add := func(uuid, name string) {
		if uuid != "" && !left[uuid] && slices.Contains(in.Erased, uuid) {
			out = append(out, engine.Gone{UUID: uuid, Name: name})
		}
	}
	for _, x := range model.Containers(c) {
		add(model.Str(x.Uuid), x.Name)
	}
	for _, x := range model.Machines(c) {
		add(model.Str(x.Uuid), x.Name)
	}
	return out
}

// adopt puts the configuration of the other member in force.
func (m *Manager) adopt(ctx context.Context, in configuration) error {
	m.applying.Lock()
	defer m.applying.Unlock()
	mine, c, v := m.current()
	if v.ConfirmBy != nil {
		return engine.ErrPending
	}
	if in.Stamp.Digest == mine.Digest {
		mine.Count = max(mine.Count, in.Stamp.Count)
		m.note(mine)
		return nil
	}
	if !newer(in.Stamp, in.From, mine) {
		return errors.New("this member has a newer configuration")
	}
	model.Normalize(&in.Config)
	if digest(in.Config) != in.Stamp.Digest {
		return errors.New("the other member has other software, and this one does not know all of its settings. Update both to the same version")
	}
	model.Modernize(&in.Config) // from a member before its update
	model.KeepWebPort(&in.Config)
	id, err := m.id()
	if err != nil {
		return err
	}
	if len(model.List(model.Cluster(in.Config).Members)) == 0 {
		return errors.New("the other member ended the cluster")
	}
	from := "the cluster"
	if ms := model.List(model.Cluster(in.Config).Members); in.From >= 0 && in.From < len(ms) {
		from = ms[in.From].Name
	}
	_, err = m.engine.Take(ctx, "cluster member", from+": "+in.Comment, 0, func(c *model.Config) error {
		*c = model.Clone(in.Config)
		return nil
	})
	if err != nil && !errors.Is(err, engine.ErrNoChanges) {
		return err
	}
	if err == nil {
		m.engine.Erased(follows(c, in))
	}
	if in.Stamp.Count == mine.Count {
		events.Publish("cluster-conflict", from, fmt.Sprintf("Both members were changed while they could not reach each other. The configuration of %s counts. The other one is version %d in the history of the other member", from, v.Version))
	}
	m.note(in.Stamp)
	if self, _ := member(model.Cluster(c), id.Fingerprint); self >= 0 {
		if self, _ = member(model.Cluster(in.Config), id.Fingerprint); self < 0 {
			slog.Warn("this firewall was removed from the cluster")
		}
	}
	return nil
}

// ---- status and orders ----

// Status describes both members.
func (m *Manager) Status() api.ClusterStatus {
	out := api.ClusterStatus{Members: []api.ClusterMemberStatus{}}
	c := model.Cluster(m.engine.View())
	id, err := m.id()
	if len(model.List(c.Members)) == 0 || err != nil {
		return out
	}
	self, _ := member(c, id.Fingerprint)
	fault := m.engine.Fault()
	m.applying.Lock()
	mine, _, _ := m.current()
	m.applying.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	st, o := m.state, m.other
	if st == nil {
		out.Problem = model.Ptr("The failover service does not run")
		st = &State{Self: self}
	}
	if self < 0 || st.Self < 0 {
		out.Removed = model.Ptr(true)
	}
	talks := time.Since(o.last) < lostAfter
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	for n, x := range model.List(c.Members) {
		s := api.ClusterMemberStatus{Name: x.Name, Active: []string{}, FailedPorts: []string{}}
		if n == self {
			out.Self = &x.Name
			s.Online, s.SoftwareVersion, s.Standby = true, &m.software, st.Standby
			s.Active, s.FailedPorts = filled(st.Serves), filled(st.Failed)
			s.InSync = !talks || !newer(o.hello.Stamp, 1-n, mine)
			s.Refused, s.Fault = text(m.refused), text(fault)
		} else {
			s.Online = st.Other || talks
			s.Active, s.Standby = filled(st.OtherServes), st.OtherStandby
			if !o.last.IsZero() {
				s.LastContact, s.SoftwareVersion = &o.last, text(o.hello.Software)
				s.InSync = talks && o.hello.Stamp.Digest == mine.Digest
				s.Refused, s.Fault, s.FailedPorts = text(o.hello.Refused), text(o.hello.Fault), filled(o.hello.Failed)
			}
		}
		out.Members = append(out.Members, s)
	}
	if len(out.Members) > 1 && self >= 0 && out.Problem == nil {
		link := model.Str(c.Link)
		i, err := net.InterfaceByName(link)
		switch {
		case err != nil || i.Flags&net.FlagRunning == 0:
			out.Problem = model.Ptr("The cable between the members is not connected on " + link)
		case !st.Other:
			out.Problem = model.Ptr("The other member does not answer. This one does all the work")
		case !talks:
			out.Problem = model.Ptr("The members see each other, but the cable between them does not work. The configuration and connections are not kept the same")
		}
	}
	return out
}

func filled(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// SetStandby takes the work away from a member, or gives it back.
func (m *Manager) SetStandby(ctx context.Context, name string, on bool) error {
	self, other, c, err := m.members()
	if err != nil {
		return err
	}
	n := slices.IndexFunc(model.List(c.Members), func(x api.ClusterMember) bool { return x.Name == name })
	switch {
	case n < 0:
		return fmt.Errorf("the cluster has no member named %q", name)
	case n == self:
		return m.standby(on)
	}
	return m.ask(ctx, other, "PUT", "/standby", on, nil)
}

func (m *Manager) standby(on bool) error {
	f := filepath.Join(m.run, standbyFile)
	if on {
		return os.WriteFile(f, nil, 0o600)
	}
	if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (m *Manager) members() (self, other int, c api.Cluster, err error) {
	c = m.cluster()
	if len(model.List(c.Members)) == 0 {
		return -1, -1, c, ErrNone
	}
	id, err := m.id()
	if err != nil {
		return -1, -1, c, err
	}
	self, other = member(c, id.Fingerprint)
	return self, other, c, nil
}

// Create makes this firewall the first member of a new cluster.
func (m *Manager) Create(ctx context.Context, user, name, link string) error {
	id, err := m.id()
	if err != nil {
		return err
	}
	secret := newSecret() // once, because the change is made in the draft too
	_, err = m.engine.Change(ctx, user, "Made the cluster", 0, func(c *model.Config) error {
		if model.Clustered(*c) {
			return errors.New("this firewall is in a cluster already")
		}
		c.Cluster = &api.Cluster{Link: &link, Secret: &secret, Members: &[]api.ClusterMember{{Name: name, Key: &id.Fingerprint}}}
		return nil
	})
	return err
}

// Remove takes a member out of the cluster.
func (m *Manager) Remove(ctx context.Context, user, name string) error {
	self, other, c, err := m.members()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(model.List(c.Members), func(x api.ClusterMember) bool { return x.Name == name }) {
		return fmt.Errorf("the cluster has no member named %q", name)
	}
	if other < 0 {
		return errors.New("this is the last member. End the cluster with cluster leave instead")
	}
	if self < 0 {
		return errors.New("this firewall was removed from the cluster already")
	}
	drop := func(c *model.Config) error {
		if c.Cluster == nil {
			return ErrNone
		}
		ms := slices.DeleteFunc(slices.Clone(model.List(c.Cluster.Members)), func(x api.ClusterMember) bool { return x.Name == name })
		c.Cluster.Members = &ms
		return nil
	}
	comment := "Removed " + name + " from the cluster"
	m.applying.Lock()
	defer m.applying.Unlock()
	mine, next, v := m.current()
	if v.ConfirmBy != nil {
		return engine.ErrPending
	}
	next = model.Clone(next)
	_ = drop(&next)
	if p := model.Validate(next); len(p) > 0 {
		return engine.Problems(p)
	}
	mine = stamp{mine.Count + 1, digest(next)}
	// The other one hears it first, because the members stop talking then.
	err = m.ask(ctx, other, "PUT", "/configuration", configuration{mine, self, comment, next, m.erased()}, nil)
	if err != nil && name == model.List(c.Members)[self].Name {
		return fmt.Errorf("the other member has to take over first: %w", err)
	} else if err != nil {
		slog.Warn("the removed member does not know that it was removed", "name", name, "error", err)
	}
	if _, err := m.engine.Change(ctx, user, comment, 0, drop); err != nil {
		return err
	}
	m.note(mine)
	return nil
}

// Leave ends the cluster on this firewall.
func (m *Manager) Leave(ctx context.Context, user string) error {
	self, other, _, err := m.members()
	if err != nil {
		return err
	}
	m.mu.Lock()
	removed := m.state != nil && m.state.Self < 0
	m.mu.Unlock()
	if self >= 0 && other >= 0 && !removed {
		return errors.New("remove one of the members first. Both would have the same addresses otherwise")
	}
	_, err = m.engine.Change(ctx, user, "Ended the cluster", 0, func(c *model.Config) error {
		c.Cluster = nil
		return nil
	})
	return err
}

// ---- leases of the DHCP server ----

// mergeLeases joins two lease files. Of two leases for an address, the one that
// ends later counts.
func mergeLeases(a, b string) string {
	type lease struct {
		ends int64
		line string
	}
	best := map[string]lease{}
	var order []string
	for _, l := range strings.Split(a+"\n"+b, "\n") {
		f := strings.Fields(l)
		var ends int64
		if len(f) < 4 {
			continue // such as the identity of the server for DHCPv6
		}
		if _, err := fmt.Sscan(f[0], &ends); err != nil {
			continue
		}
		old, ok := best[f[2]]
		if !ok {
			order = append(order, f[2])
		}
		// Zero stands for a lease that never ends.
		if !ok || ends == 0 || old.ends != 0 && ends > old.ends {
			best[f[2]] = lease{ends, l}
		}
	}
	slices.SortFunc(order, cmp.Compare[string])
	var out strings.Builder
	for _, k := range order {
		out.WriteString(best[k].line + "\n")
	}
	return out.String()
}

// takeLeases prepares the DHCP server for interfaces that the other member
// served until now.
func (m *Manager) takeLeases(ctx context.Context, before, now []string) {
	c := m.engine.View()
	if !slices.ContainsFunc(c.Dhcp, func(d api.DhcpServer) bool {
		return slices.Contains(now, d.Interface) && !slices.Contains(before, d.Interface)
	}) {
		return
	}
	theirs, err := os.ReadFile(m.path(leasesFile))
	if err != nil {
		return
	}
	ours, err := os.ReadFile(m.leases)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
	all := mergeLeases(string(ours), string(theirs))
	if all == mergeLeases(string(ours), "") {
		return
	}
	if err := errors.Join(store.Write(m.leases, []byte(all), 0o644), m.Restart(ctx)); err != nil {
		slog.Error("cannot take over the DHCP leases", "error", err)
	}
}
