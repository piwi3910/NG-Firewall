package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/deviceplugin"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/events"
	"github.com/azrtydxb/Kuvryn-Guard/internal/hardware"
	"github.com/azrtydxb/Kuvryn-Guard/internal/machines"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

const (
	// modulesDir has a description and the image of each installed module.
	modulesDir = "/usr/share/kvguard/modules"
	cgroup     = "/sys/fs/cgroup/system.slice/kvguard-platform.service"
	tick       = 5 * time.Second
	// repeat is how often everything is applied again without a change.
	repeat = 10 * time.Minute
	// slow is how long a start may take before it counts as a fault.
	slow = 5 * time.Minute
	// steady is how long a container has to run before a fault is over.
	steady = time.Minute
	// watched is how long usage is measured after somebody looked at it.
	watched = time.Minute
)

// module describes an optional feature that runs in containers. Its package
// brings the image, so nothing is downloaded when it is switched on.
type module struct {
	Image   string `json:"image"`
	Version string `json:"version"`
	Archive string `json:"archive"`
}

var packages = []struct{ module, name, purpose string }{
	{"platform", "kvguard-platform", "Runs the modules and your own containers"},
	{"ips", "kvguard-ips", "Looks for attacks in the traffic of policies that ask for it"},
	{"antivirus", "kvguard-antivirus", "Scans downloads for malware, for policies that ask for it"},
	{"dns-filter", "kvguard-dns-filter", "Blocks unwanted names for the zones with dns access"},
	{"ai-gateway", "kvguard-ai-gateway", "Gives programs in your network one address for AI services, with limits"},
	{backupModule, "kvguard-backup", "Backs up containers and virtual machines with Velero"},
	{virtualModule, "", "Runs your virtual machines. It is downloaded when you add the first one"},
}

// Manager makes Kubernetes run what the configuration says. It never changes
// addresses, routes or firewall rules, and nothing waits for it.
type Manager struct {
	enabled bool
	wake    chan struct{}
	// Ready asks a module whether it does its work. An error is a fault.
	Ready map[string]func(context.Context) (bool, error)

	mu         sync.Mutex
	config     model.Config
	since      time.Time // when the configuration last changed
	looked     time.Time
	modules    map[string]api.ModuleStatus
	containers map[string]api.ContainerStatus
	digests    map[string]string // of the images that containers run
	refused    []model.Renamed   // what would take back new names that failed
	machines   map[string]api.VirtualMachineStatus
	reach      *client      // the same as client, for those who do not wait for Run
	entered    model.Config // as people see it
	held       map[string]bool
	paused     map[string]paused // see spill
	steps      int               // that Run took
	backups    *Backups
	cleaning   cleaning
	deleting   sync.WaitGroup

	// more is run like a module, for tests.
	more []object

	// Gone hears the hardware addresses of virtual machines that were deleted for good.
	Gone func(addresses []string)
	// Log puts an entry in the log that nobody needs a message about.
	Log func(kind, name, text string)

	// Only Run uses these.
	client  *client
	applied string
	when    time.Time
	images  map[string]bool
	used    map[string]usage
	cpuTime float64
	cpuAt   time.Time
	waiting map[string]time.Time // since when something is starting
	told    map[string]bool      // the faults that were told about
	publish func(kind, subject, text string)
	virtual virtual
	devices *devices
	// plugged is what Wire did at each port, and unplugged why it failed last.
	plugged   map[string]string
	fenced    map[string]string // the same for fenceAll
	unplugged string
	room      room
	writers   map[string]string // the pods of the user by their uid, for spill
	spilled   time.Time         // when spill last ended one
	unlimited string            // why limit failed last
	answered  time.Time         // when Kubernetes last did
	revived   time.Time         // when it was last started again
	// velero is also set while it is not known whether it is there.
	velero bool
	// stored is how the disks on storage profiles are.
	stored stored

	// Stored asks for that. Without it there are none.
	Stored func(context.Context) ([]storage.State, error)
}

// New creates a manager. When enabled is false, it only remembers what it was
// told, for tests without systemd.
func New(enabled bool) *Manager {
	m := &Manager{enabled: enabled, plugged: map[string]string{}, fenced: map[string]string{}, wake: make(chan struct{}, 1), Ready: map[string]func(context.Context) (bool, error){},
		modules: map[string]api.ModuleStatus{}, containers: map[string]api.ContainerStatus{}, images: map[string]bool{},
		waiting: map[string]time.Time{}, told: map[string]bool{}, publish: events.Publish, Log: func(string, string, string) {}, machines: map[string]api.VirtualMachineStatus{}, velero: true, virtual: virtual{disks: machines.New(render.VolumesDir), installed: true}, room: room{from: "/var/log"}}
	m.virtual.disks.Done, m.devices = m.poke, newDevices()
	return m
}

// Devices tells how to find the devices of the firewall that containers and virtual
// machines may have.
func (m *Manager) Devices(look func(model.Config) []hardware.HostDevice) { m.devices.look = look }

func readModule(name string) (module, error) {
	var m module
	b, err := os.ReadFile(filepath.Join(modulesDir, name+".json"))
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(b, &m)
}

// needs lists the modules that c uses.
func needs(c model.Config) []string {
	var out []string
	if render.NeedsPlatform(c) {
		out = append(out, "platform")
	}
	if len(model.IpsModes(c)) > 0 {
		out = append(out, "ips")
	}
	if model.Scans(c) {
		out = append(out, "antivirus")
	}
	if model.DnsFiltering(c) {
		out = append(out, "dns-filter")
	}
	if _, on := model.AiGateway(c); on {
		out = append(out, "ai-gateway")
	}
	if model.BacksUpWorkloads(c) {
		out = append(out, backupModule)
	}
	return out
}

// Prepare is part of engine.Follower.
func (m *Manager) Prepare(c model.Config) error {
	if !m.enabled {
		return nil
	}
	var missing engine.Problems
	for _, n := range needs(c) {
		if _, err := readModule(n); err != nil {
			i := slices.IndexFunc(packages, func(p struct{ module, name, purpose string }) bool { return p.module == n })
			path := map[string]string{"ips": "ips", "antivirus": "antivirus", "dns-filter": "dnsFilter", "ai-gateway": "aiGateway", backupModule: "workloadBackup"}[n]
			if n == "platform" {
				switch {
				case len(model.IpsModes(c)) > 0:
					path = "ips"
				case model.Scans(c):
					path = "antivirus"
				case model.DnsFiltering(c):
					path = "dnsFilter"
				case slices.Contains(needs(c), "ai-gateway"):
					path = "aiGateway"
				case model.BacksUpWorkloads(c):
					path = "workloadBackup"
				default:
					path = "containers"
				}
			}
			missing = append(missing, api.Problem{Path: []string{path}, Message: "The package " + packages[i].name + " is not installed"})
		}
	}
	if len(missing) > 0 {
		return missing
	}
	return nil
}

// Local is part of engine.Local: a container runs where its network is served.
func (m *Manager) Local() {}

// Running is part of engine.Follower.
func (m *Manager) Running(c model.Config) {
	m.mu.Lock()
	m.config, m.since, m.paused = c, time.Now(), nil
	m.mu.Unlock()
	m.poke()
}

// Entered is part of engine.Entered.
func (m *Manager) Entered(c model.Config) {
	m.mu.Lock()
	m.entered = c
	m.mu.Unlock()
}

// Again looks at once whether containers have to be replaced, because files
// that they read changed.
func (m *Manager) Again() { m.poke() }

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Run works until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	if !m.enabled {
		return
	}
	go emptyTrash(render.VolumesDir)
	go commitReleased(ctx, render.VolumesDir)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		m.mu.Lock()
		c := m.config
		m.mu.Unlock()
		m.step(ctx, m.without(c))
		m.mu.Lock()
		m.steps++
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-m.wake:
		}
	}
}

func (m *Manager) step(ctx context.Context, c model.Config) {
	if !render.NeedsPlatform(c) {
		if m.client != nil {
			m.reconnect(ctx, c)
		}
		m.client, m.applied, m.used, m.images, m.answered = nil, "", nil, map[string]bool{}, time.Time{}
		m.virtual.disks.Keep(nil)
		m.devices.keep(ctx, c)
		m.virtual.installed, m.virtual.applied, m.velero = true, "", true
		m.mu.Lock()
		m.machines, m.reach = map[string]api.VirtualMachineStatus{}, nil
		m.mu.Unlock()
		m.report(map[string]api.ModuleStatus{}, map[string]api.ContainerStatus{})
		m.cleanStopped(ctx, c)
		return
	}
	m.reconnect(ctx, c)
	m.limit(ctx)
	m.readStored(ctx, c)
	m.devices.keep(ctx, c)
	pods, err := m.reconcile(ctx, c)
	m.revive(ctx, err)
	m.mu.Lock()
	m.reach = m.client
	m.mu.Unlock()
	m.runMachines(ctx, c, err)
	if ctx.Err() != nil {
		return
	}
	m.measure(ctx)
	m.judge(ctx, c, pods, err)
	if err == nil {
		m.clean(ctx, c, pods)
	}
}

// reconnect puts the cables of containers back after their bridge was made
// again.
func (m *Manager) reconnect(ctx context.Context, c model.Config) {
	places := render.Attachments(c)
	if err := errors.Join(fenceAll(ctx, places, m.fenced), Wire(ctx, places, m.plugged)); err == nil {
		m.unplugged = ""
	} else if err.Error() != m.unplugged {
		m.unplugged = err.Error()
		slog.Warn("cannot connect apps to a port", "error", err)
	}
	for p, a := range places {
		if a.Bridge == "" {
			continue
		}
		sys := filepath.Join("/sys/class/net", LinkName(p))
		if _, err := os.Stat(sys); err != nil {
			continue
		}
		if master, _ := os.Readlink(sys + "/master"); filepath.Base(master) == a.Bridge {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/class/net", a.Bridge)); err != nil {
			continue
		}
		if out, err := exec.Command("ip", "link", "set", LinkName(p), "master", a.Bridge).CombinedOutput(); err != nil {
			slog.Warn("cannot connect a container", "container", p, "error", err, "output", string(out))
		}
	}
}

var (
	errStarting = errors.New("Kubernetes is starting")
	// errFiles is while the files of this configuration are not there yet.
	errFiles = fmt.Errorf("%w", errStarting)
)

// reconcile makes Kubernetes match c and returns the pods of each namespace.
func (m *Manager) reconcile(ctx context.Context, c model.Config) (map[string][]pod, error) {
	if b, _ := os.ReadFile(render.NetworksFile); string(b) != render.ContainerNetworks(c) {
		return nil, errFiles
	}
	if m.client == nil {
		cl, err := newClient(filepath.Join(render.PlatformDir, "admin.yaml"))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errStarting
		} else if err != nil {
			return nil, err
		}
		m.client = cl
	}
	if _, err := m.client.names(ctx, "Namespace", ""); err != nil {
		m.client = nil // it can come back with other keys
		slog.Debug("Kubernetes does not answer", "error", err)
		return nil, errStarting
	}
	images := map[string]string{}
	for _, n := range needs(c) {
		mod, err := readModule(n)
		if err != nil {
			return nil, err
		}
		if err := m.image(ctx, mod); err != nil {
			return nil, err
		}
		images[n] = mod.Image
	}
	if model.Scans(c) {
		if err := prepareAntivirus(); err != nil {
			return nil, err
		}
	}
	want := workloads(c, func(n string) string { return images[n] }, m.stored, m.devices.stamp)
	if b := m.backups; model.BacksUpWorkloads(c) && b != nil {
		want = append(want, velero(c, images[backupModule], b.state.Key)...)
	}
	want = append(want, m.more...)
	b, err := json.Marshal(want)
	if err != nil {
		return nil, err
	}
	if m.applied != string(b) || time.Since(m.when) > repeat {
		if err := makeFiles(containerFiles, render.VolumesDir, c); err != nil {
			return nil, err
		}
		if err := m.apply(ctx, want); err != nil {
			return nil, err
		}
		dropFiles(containerFiles, c)
		m.applied, m.when = string(b), time.Now()
	}
	pods := map[string][]pod{}
	for _, ns := range []string{SystemNamespace, UserNamespace} {
		if pods[ns], err = m.client.pods(ctx, ns); err != nil {
			return nil, err
		}
	}
	m.writers = map[string]string{}
	for _, p := range pods[UserNamespace] {
		if strings.HasSuffix(p.Metadata.Name, "-0") { // and not a virtual machine
			m.writers[p.Metadata.UID] = p.Metadata.Name
		}
	}
	// StatefulSets leave it to us to replace what is out of date.
	for _, o := range want {
		kind, ns, name := place(o)
		if kind != "StatefulSet" {
			continue
		}
		now := o["spec"].(object)["template"].(object)["metadata"].(object)["annotations"].(object)[hashNote]
		for _, p := range pods[ns] {
			if p.Metadata.Labels[appLabel] == name && p.Metadata.Deleting == nil && p.Metadata.Notes[hashNote] != now {
				if err := m.client.remove(ctx, "Pod", ns, p.Metadata.Name); err != nil {
					return nil, err
				}
			}
		}
	}
	return pods, nil
}

func (m *Manager) apply(ctx context.Context, want []object) error {
	first := base()
	if slices.ContainsFunc(want, func(o object) bool { return o["kind"] == "DaemonSet" }) {
		more, err := veleroBase()
		if err != nil {
			return err
		}
		first, m.velero = append(first, more...), true
	} else if m.velero {
		if err := m.removeVelero(ctx); err != nil {
			return err
		}
		m.velero = false
	}
	keep := map[string]bool{}
	for _, o := range append(first, want...) {
		if err := m.client.apply(ctx, o); err != nil {
			return err
		}
		kind, ns, name := place(o)
		keep[kind+"/"+ns+"/"+name] = true
	}
	for ns, kind := range map[string]string{SystemNamespace: "Deployment", UserNamespace: "StatefulSet"} {
		names, err := m.client.names(ctx, kind, ns)
		if err != nil {
			return err
		}
		for _, n := range names {
			if !keep[kind+"/"+ns+"/"+n] {
				if err := m.client.remove(ctx, kind, ns, n); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// image loads the image of a module from its package.
// output is what a command prints, with what it complains about in the error.
func output(cmd *exec.Cmd) ([]byte, error) {
	var bad bytes.Buffer
	cmd.Stderr = &bad
	out, err := cmd.Output()
	if err != nil {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(bad.String()))
	}
	return out, err
}

func (m *Manager) image(ctx context.Context, mod module) error {
	if m.images[mod.Image] && time.Since(m.when) < repeat {
		return nil
	}
	have, err := ctr(ctx, "ls", "-q")
	if err != nil {
		return errStarting
	}
	if !slices.Contains(strings.Fields(string(have)), mod.Image) {
		if _, err := ctr(ctx, "import", filepath.Join(modulesDir, filepath.Base(mod.Archive))); err != nil {
			return fmt.Errorf("the image %s cannot be loaded: %w", mod.Image, err)
		}
	}
	m.images[mod.Image] = true
	return nil
}

// measure finds what everything uses, but only while somebody looks.
func (m *Manager) measure(ctx context.Context) {
	m.mu.Lock()
	idle := time.Since(m.looked) > watched
	m.mu.Unlock()
	if idle {
		m.used, m.cpuAt = nil, time.Time{}
		return
	}
	used := map[string]usage{}
	if m.client != nil {
		if u, err := m.client.usage(ctx); err == nil {
			used = u
		}
	}
	number := func(file, key string) float64 {
		b, _ := os.ReadFile(filepath.Join(cgroup, file))
		for l := range strings.Lines(string(b)) {
			f := strings.Fields(l)
			if len(f) == 1 && key == "" || len(f) == 2 && f[0] == key {
				n, _ := strconv.ParseFloat(f[len(f)-1], 64)
				return n
			}
		}
		return 0
	}
	now, cpu := time.Now(), number("cpu.stat", "usage_usec")/1e6
	own := usage{memory: int64(number("memory.current", "") - number("memory.stat", "inactive_file"))}
	if !m.cpuAt.IsZero() {
		if s := now.Sub(m.cpuAt).Seconds(); s > 0 {
			own.cpu = max(cpu-m.cpuTime, 0) / s * 100
		}
	}
	m.cpuTime, m.cpuAt = cpu, now
	used["platform"] = own
	m.used = used
}

// condition turns the state of a pod into ours.
func condition(p pod) (state api.ModuleState, message string, restarts int) {
	state = api.ModuleStateStarting
	if p.Status.Phase == "Failed" && p.Status.Message != "" {
		return api.ModuleStateFault, p.Status.Message, 0 // such as for what it wrote outside its volumes
	}
	for _, c := range p.Status.Conditions {
		if c.Type == "PodScheduled" && c.Status == "False" {
			if strings.Contains(c.Message, deviceplugin.Domain) {
				// For a moment after Kubernetes started, until it knows our devices again.
				return state, "Waiting for a device of the firewall", 0
			}
			return api.ModuleStateFault, c.Message, 0
		}
	}
	bad, others := "", 0
	for _, c := range p.Status.First {
		others += c.Restarts
		if s := trouble(c); s != "" && bad == "" {
			if bad = s; c.Name != model.WaitName {
				bad = c.Name + ": " + s
			}
		}
	}
	if bad != "" {
		return api.ModuleStateFault, bad, others
	}
	restarts = others
	for _, c := range p.Status.Containers {
		restarts += c.Restarts
		if c.State.Running != nil {
			state = api.ModuleStateRunning
		} else if s := trouble(c); s != "" {
			state, message = api.ModuleStateFault, s
		}
	}
	return state, message, restarts
}

// trouble says why a container does not run, or nothing while it just starts.
func trouble(c containerState) string {
	if c.State.Waiting == nil {
		return ""
	}
	switch w := c.State.Waiting; {
	case w.Reason == "ContainerCreating" || w.Reason == "PodInitializing" || w.Reason == "":
		return ""
	case w.Reason == "CrashLoopBackOff" && c.Last.Terminated != nil:
		t := c.Last.Terminated
		return fmt.Sprintf("It stops right after it starts, with code %d (%s)", t.ExitCode, t.Reason)
	case w.Reason == "CrashLoopBackOff":
		return "It stops right after it starts"
	case w.Message != "":
		return w.Message
	default:
		return w.Reason
	}
}

// unsteady reports whether p runs only since a moment, after it stopped by
// itself. It may stop again.
func unsteady(p pod) bool {
	return slices.ContainsFunc(slices.Concat(p.Status.First, p.Status.Containers), func(c containerState) bool {
		return c.Restarts > 0 && (c.State.Running == nil || time.Since(c.State.Running.Since) < steady)
	})
}

// companions tells how those of x are in its pod.
func companions(x api.Container, p pod) *[]api.CompanionStatus {
	var out []api.CompanionStatus
	for _, y := range model.Companions(x) {
		s := api.CompanionStatus{Name: y.Name, Image: y.Image, State: api.ModuleStateStarting}
		for _, c := range p.Status.First {
			if c.Name != y.Name {
				continue
			}
			s.Restarts = &c.Restarts
			if t := trouble(c); t != "" {
				s.State, s.Message = api.ModuleStateFault, &t
			} else if c.State.Running != nil {
				s.State = api.ModuleStateRunning
			} else if t := c.State.Terminated; model.Bool(y.Once) && t != nil && t.ExitCode == 0 {
				s.State, s.Message = api.ModuleStateOff, model.Ptr("It did its work")
			}
		}
		out = append(out, s)
	}
	if out == nil {
		return nil
	}
	return &out
}

func find(pods []pod, app string) (pod, bool) {
	i := slices.IndexFunc(pods, func(p pod) bool { return p.Metadata.Labels[appLabel] == app && p.Metadata.Deleting == nil })
	if i < 0 {
		return pod{}, false
	}
	return pods[i], true
}

// stops reports whether systemd keeps starting Kubernetes in vain.
func stops(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "-P", "NRestarts", "-P", "ActiveState", "kvguard-platform.service").Output()
	return err == nil && givesUp(string(out))
}

func givesUp(shown string) bool {
	for _, w := range strings.Fields(shown) {
		if n, err := strconv.Atoi(w); w == "failed" || err == nil && n >= 3 {
			return true
		}
	}
	return false
}

// judge works out the state of each module and container.
func (m *Manager) judge(ctx context.Context, c model.Config, pods map[string][]pod, err error) {
	m.mu.Lock()
	since, before := m.since, m.containers
	m.mu.Unlock()
	// late reports whether something is starting for too long. A new
	// configuration gives it more time.
	late := func(name string, starting bool) bool {
		if !starting {
			delete(m.waiting, name)
			return false
		}
		from, ok := m.waiting[name]
		if !ok || from.Before(since) {
			from = time.Now()
			m.waiting[name] = from
		}
		return time.Since(from) > slow
	}
	modules, containers := map[string]api.ModuleStatus{}, map[string]api.ContainerStatus{}
	digests := map[string]string{}
	for _, p := range pods[UserNamespace] {
		for _, x := range slices.Concat(p.Status.First, p.Status.Containers) {
			if _, d, ok := strings.Cut(x.ImageID, "@"); ok && p.Metadata.Deleting == nil {
				name := p.Metadata.Labels[appLabel]
				if x.Name != name {
					name += "/" + x.Name
				}
				digests[name] = d
			}
		}
	}
	m.mu.Lock()
	m.digests = digests
	m.mu.Unlock()

	k := api.ModuleStatus{State: api.ModuleStateRunning}
	slowly := late("platform", errors.Is(err, errStarting))
	if err != nil {
		k.State, k.Message = api.ModuleStateFault, model.Ptr(err.Error())
		if errors.Is(err, errStarting) {
			if stops(ctx) {
				k.Message = model.Ptr("Kubernetes stops right after it starts. See journalctl -u kvguard-platform")
			} else if !slowly {
				k.State = api.ModuleStateStarting
			}
		}
	}
	if u, ok := m.used["platform"]; ok {
		k.MemoryBytes, k.CpuPercent = &u.memory, &u.cpu
	}
	modules["platform"] = k

	// feature works out the state of a module from the pods it needs and what it
	// says itself.
	feature := func(name, loading string, apps ...string) {
		s := api.ModuleStatus{State: api.ModuleStateRunning}
		var memory int64
		var cpu float64
		for _, app := range apps {
			p, ok := find(pods[SystemNamespace], app)
			state, message := api.ModuleStateStarting, ""
			if ok {
				state, message, _ = condition(p)
				u := m.used[SystemNamespace+"/"+p.Metadata.Name]
				memory, cpu = memory+u.memory, cpu+u.cpu
			}
			if state != api.ModuleStateRunning && s.State != api.ModuleStateFault {
				s.State = state
				if message != "" {
					s.Message = &message
				}
			}
		}
		if m.used != nil {
			s.MemoryBytes, s.CpuPercent = &memory, &cpu
		}
		// The modules work without Kubernetes, so what they say counts most.
		if f := m.Ready[name]; f != nil {
			ready, err := f(ctx)
			switch {
			case err != nil:
				s.State, s.Message = api.ModuleStateFault, model.Ptr(err.Error())
			case ready:
				s.State, s.Message = api.ModuleStateRunning, nil
			case s.State == api.ModuleStateRunning:
				s.State, s.Message = api.ModuleStateStarting, model.Ptr(loading)
			}
		}
		if late(name, s.State == api.ModuleStateStarting) {
			s.State = api.ModuleStateFault
			if s.Message == nil {
				s.Message = model.Ptr("It does not start")
			}
		}
		modules[name] = s
	}
	if modes := model.IpsModes(c); len(modes) > 0 {
		var apps []string
		for _, mode := range modes {
			apps = append(apps, "ips-"+string(mode))
		}
		feature("ips", "Loading signatures", apps...)
	}
	if model.Scans(c) {
		loading := "Loading signatures"
		if !hasSignatures() {
			loading = "Downloading the first signatures"
		}
		feature("antivirus", loading, antivirusApp)
	}
	if model.DnsFiltering(c) {
		feature("dns-filter", "Loading settings", dnsEngine, dnsManager)
	}
	if _, on := model.AiGateway(c); on {
		feature("ai-gateway", "Loading settings", aiGatewayApp)
	}
	if model.BacksUpWorkloads(c) {
		feature(backupModule, "", veleroApp, nodeAgentApp)
	}

	for _, x := range model.Containers(c) {
		m.mu.Lock()
		why := m.whyPaused(x.Name)
		m.mu.Unlock()
		if why != "" {
			containers[x.Name] = api.ContainerStatus{State: api.ModuleStateFault, Message: &why}
			continue
		}
		if model.Bool(x.Disabled) {
			continue
		}
		s := api.ContainerStatus{State: api.ModuleStateStarting}
		if p, ok := find(pods[UserNamespace], x.Name); ok {
			state, message, restarts := condition(p)
			s.State, s.Restarts = state, &restarts
			if message != "" {
				s.Message = &message
			}
			if state == api.ModuleStateStarting && x.WaitFor != nil && slices.ContainsFunc(p.Status.First, func(c containerState) bool { return c.Name == model.WaitName && c.State.Running != nil }) {
				s.Message = model.Ptr("Waiting for " + *x.WaitFor + " to answer")
			}
			if s.State == api.ModuleStateRunning && s.Message == nil {
				s.Message = m.devices.absent(x)
			}
			// Otherwise a container that stops again and again would be well
			// for a moment each time.
			if old := before[x.Name]; old.State == api.ModuleStateFault && state != api.ModuleStateFault && unsteady(p) {
				s.State, s.Message = old.State, old.Message
			}
			s.Companions = companions(x, p)
			if u, ok := m.used[UserNamespace+"/"+p.Metadata.Name]; ok {
				s.MemoryBytes, s.CpuPercent = &u.memory, &u.cpu
			}
		} else if note := m.stored.waiting(model.DisksOf(x)); note != "" {
			s.Message = &note
			if late("container "+x.Name, true) {
				s.State = api.ModuleStateFault
			}
		} else if err != nil {
			s.Message = model.Ptr(err.Error())
			if k.State == api.ModuleStateFault {
				s.State = k.State
			}
		}
		containers[x.Name] = s
	}
	m.judgeMachines(c, modules, pods, late)
	m.report(modules, containers)
}

// report keeps the states and tells about those that went wrong or recovered.
func (m *Manager) report(modules map[string]api.ModuleStatus, containers map[string]api.ContainerStatus) {
	m.mu.Lock()
	m.modules, m.containers = modules, containers
	m.mu.Unlock()
	still := map[string]bool{}
	tell := func(kind, name string, now api.ModuleState, message *string) {
		id := kind + " " + name
		still[id] = m.told[id]
		switch {
		case now == api.ModuleStateFault && !m.told[id]:
			still[id] = true
			m.publish(kind+"-fault", name, fmt.Sprintf("%s does not work: %s", name, model.Str(message)))
		case now == api.ModuleStateRunning && m.told[id]:
			still[id] = false
			m.publish(kind+"-running", name, name+" works again")
		}
	}
	for n, s := range modules {
		tell("module", n, s.State, s.Message)
	}
	for n, s := range containers {
		tell("container", n, s.State, s.Message)
	}
	for _, s := range m.Machines() {
		tell("container", s.Name, s.State, s.Message)
	}
	m.told = still
}

// look says that somebody wants to know what everything uses.
func (m *Manager) look() {
	if time.Since(m.looked) > watched {
		m.poke()
	}
	m.looked = time.Now()
}

// Modules lists all optional features, also those that are off.
func (m *Manager) Modules() []api.ModuleStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.look()
	needed := needs(m.config)
	out := []api.ModuleStatus{}
	for _, p := range packages {
		s, ok := m.modules[p.module]
		if !ok {
			s = api.ModuleStatus{State: api.ModuleStateOff}
			if slices.Contains(needed, p.module) {
				s.State = api.ModuleStateStarting
			}
		}
		s.Name, s.Description = p.module, p.purpose
		if p.module == virtualModule {
			s.Version = model.Ptr(strings.TrimPrefix(kubevirtVersion, "v"))
		} else if mod, err := readModule(p.module); err == nil {
			s.Version = &mod.Version
		} else if s.State == api.ModuleStateOff {
			s.Message = model.Ptr("Not installed")
		}
		out = append(out, s)
	}
	return out
}

// State tells how a container of the user is, without measuring what it uses.
func (m *Manager) State(container string) (s api.ContainerStatus, known bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, known = m.containers[container]
	return s, known
}

// ModuleState tells how a module is, without measuring what it uses.
func (m *Manager) ModuleState(name string) (s api.ModuleStatus, known bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, known = m.modules[name]
	return s, known
}

// Digest returns which image a container of the user runs, or nothing if that is
// not known. A companion is such as unifi/db.
func (m *Manager) Digest(container string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.digests[container]
}

// Containers lists the containers of the user.
func (m *Manager) Containers() []api.ContainerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.look()
	out := []api.ContainerStatus{}
	for _, x := range model.Containers(m.config) {
		s, ok := m.containers[x.Name]
		if !ok {
			s.State = api.ModuleStateStarting
		}
		if model.Bool(x.Disabled) {
			s.State = api.ModuleStateOff
		}
		s.Name, s.Image = x.Name, x.Image
		for _, f := range model.List(x.VirtualFunctions) {
			s.VirtualFunctions = model.Ptr(append(model.List(s.VirtualFunctions), f.Name+" at "+f.Interface))
		}
		if x.Address != "" {
			s.Address = &x.Address
		}
		out = append(out, s)
	}
	return out
}
