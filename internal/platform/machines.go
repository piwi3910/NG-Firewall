package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/machines"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// virtualModule is how KubeVirt is called in the list of modules.
const virtualModule = "virtual-machines"

// virtual is what Run knows about virtual machines. Nothing else uses it, except for
// disks.
type virtual struct {
	disks *machines.Disks
	// emulate is for tests on machines without help from the processor.
	emulate bool
	// installed is also set while it is not known, and then found out.
	installed bool
	applied   string // the objects that were applied last
	when      time.Time
	setUp     time.Time         // when KubeVirt was applied
	permitted string            // the devices of the firewall that it knew then
	devices   map[string]string // what is to say about those of a machine
	ready     bool              // KubeVirt takes machines
	pods      []pod             // those of KubeVirt
	vms       map[string]vm
	disk      map[string]string // what the disks of a machine wait for
	bad       map[string]error
	err       error
}

// runMachines makes KubeVirt run the machines of c, and takes it away when there are none.
// before is why Kubernetes does not work, or nothing.
func (m *Manager) runMachines(ctx context.Context, c model.Config, before error) {
	v := &m.virtual
	v.disk, v.devices, v.bad, v.err = map[string]string{}, map[string]string{}, map[string]error{}, before
	on, names := []api.VirtualMachine{}, map[string]bool{}
	for _, x := range model.Machines(c) {
		if !model.Bool(x.Disabled) {
			on, names[x.Name] = append(on, x), true
		}
	}
	v.disks.Keep(names)
	// Downloads need nothing of Kubernetes, and take longest.
	var can []api.VirtualMachine
	waits := map[string]bool{}
	for _, x := range on {
		if note := m.stored.waiting(machineDisks(x)); note != "" {
			v.disk[x.Name], waits[x.Name] = note, true
		} else if ready, note, err := v.disks.Ready(x); err != nil {
			v.bad[x.Name] = err
		} else if !ready {
			v.disk[x.Name] = note
		} else {
			can = append(can, x)
		}
	}
	if before != nil {
		return
	}
	// A restore only takes a moment, and KubeVirt needs minutes to go and come back.
	if len(on) == 0 && !m.restoresMachine() {
		if v.installed {
			v.err = m.removeKubevirt(ctx)
		}
		return
	}
	// Without its disk, a machine must not run on.
	for n := range waits {
		delete(names, n)
	}
	v.err = m.keepMachines(ctx, c, can, names)
}

func (m *Manager) keepMachines(ctx context.Context, c model.Config, can []api.VirtualMachine, names map[string]bool) error {
	v := &m.virtual
	v.installed = true
	if there, leaving, _, err := m.client.kubevirt(ctx); err != nil {
		return err
	} else if leaving {
		// What is applied now would go too. So the last one has to be away first.
		v.setUp, v.applied, v.ready = time.Time{}, "", false
		return nil
	} else if !there {
		v.setUp = time.Time{}
	}
	devices := permitted(c)
	known, err := json.Marshal(devices)
	if err != nil {
		return err
	}
	if time.Since(v.setUp) > repeat || v.permitted != string(known) {
		all, err := kubevirt(v.emulate, devices)
		if err != nil {
			return err
		}
		for _, o := range all {
			err := m.client.apply(ctx, o)
			if kind, _, _ := place(o); kind == "KubeVirt" && errors.Is(err, errNotThere) {
				return nil // its definition was made a moment ago
			} else if err != nil {
				return err
			}
		}
		v.setUp, v.permitted = time.Now(), string(known)
	}
	if v.pods, err = m.client.pods(ctx, kubevirtNamespace); err != nil {
		return err
	}
	if _, _, v.ready, err = m.client.kubevirt(ctx); err != nil || !v.ready {
		v.applied = ""
		return err
	}
	if err := m.readMachines(ctx); err != nil {
		return err
	}
	for name := range v.vms {
		if !names[name] {
			if err := m.client.remove(ctx, "VirtualMachine", UserNamespace, name); err != nil {
				return err
			}
		}
	}
	running, err := list[vmi](ctx, m.client, "VirtualMachineInstance", UserNamespace)
	if err != nil {
		return err
	}
	// One that got another name still uses its disks until it is off. Two machines on
	// one disk would destroy it, so a new one waits.
	leaving := slices.ContainsFunc(running, func(r vmi) bool { return !names[r.Metadata.Name] })
	var want []object
	hashes, notes := map[string]any{}, map[string]string{}
	for _, x := range can {
		if _, there := v.vms[x.Name]; leaving && !there {
			v.disk[x.Name] = "Waiting for another machine to shut down"
			continue
		}
		dns, err := nameservers(c, x)
		if err != nil {
			v.disk[x.Name] = sentence(err.Error())
			continue
		}
		plugged, note := m.devices.ofMachine(x)
		if s := notConnected(m.devices.missing(model.List(x.HostDevices))); s != nil {
			v.devices[x.Name] = *s
		}
		notes[x.Name] = note
		l := machine(c, x, render.VolumesDir, dns, m.stored, plugged, note)
		want = append(want, l...)
		hashes[x.Name] = l[len(l)-1]["spec"].(object)["template"].(object)["metadata"].(object)["annotations"].(object)[hashNote]
	}
	b, err := json.Marshal(want)
	if err != nil {
		return err
	}
	if v.applied != string(b) || time.Since(v.when) > repeat {
		for _, o := range want {
			if err := m.client.apply(ctx, o); err != nil {
				return err
			}
		}
		v.applied, v.when = string(b), time.Now()
	}
	secrets, err := m.client.names(ctx, "Secret", UserNamespace)
	if err != nil {
		return err
	}
	for _, s := range secrets {
		if n, ok := strings.CutSuffix(s, setupSuffix); ok && !names[n] {
			if err := m.client.remove(ctx, "Secret", UserNamespace, s); err != nil {
				return err
			}
		}
	}
	for _, r := range running {
		if note, ok := notes[r.Metadata.Name]; ok && note != r.Metadata.Notes[devicesNote] && v.devices[r.Metadata.Name] == "" {
			v.devices[r.Metadata.Name] = "A device was plugged in after it started. Restart the virtual machine to use it"
		}
	}
	// KubeVirt uses a changed description at the next start, so this starts it again.
	for _, r := range running {
		if now, ok := hashes[r.Metadata.Name]; ok && r.Metadata.Deleting == nil && r.Metadata.Notes[hashNote] != now {
			if err := m.client.remove(ctx, "VirtualMachineInstance", UserNamespace, r.Metadata.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

// readMachines reads the machines that Kubernetes has.
func (m *Manager) readMachines(ctx context.Context) error {
	l, err := list[vm](ctx, m.client, "VirtualMachine", UserNamespace)
	if err != nil {
		return err
	}
	m.virtual.vms = map[string]vm{}
	for _, x := range l {
		m.virtual.vms[x.Metadata.Name] = x
	}
	return nil
}

// removeKubevirt takes one step after the other: the machines, what ran them, and then
// the operator, which has to do the step before.
func (m *Manager) removeKubevirt(ctx context.Context) error {
	v := &m.virtual
	v.setUp, v.applied, v.ready, v.pods = time.Time{}, "", false, nil
	for _, kind := range []string{"VirtualMachine", "VirtualMachineInstance"} {
		l, err := m.client.names(ctx, kind, UserNamespace)
		if errors.Is(err, errNotThere) {
			continue
		} else if err != nil {
			return err
		}
		for _, n := range l {
			if err := m.client.remove(ctx, kind, UserNamespace, n); err != nil {
				return err
			}
		}
		if len(l) > 0 {
			return nil
		}
	}
	l, err := m.client.names(ctx, "KubeVirt", kubevirtNamespace)
	if err != nil && !errors.Is(err, errNotThere) {
		return err
	}
	for _, n := range l {
		if err := m.client.remove(ctx, "KubeVirt", kubevirtNamespace, n); err != nil {
			return err
		}
	}
	if len(l) > 0 {
		return nil
	}
	if err := m.client.remove(ctx, "Deployment", kubevirtNamespace, kubevirtOperator); err != nil {
		return err
	}
	v.installed = false
	return nil
}

// judgeMachines works out the state of KubeVirt and of each machine.
func (m *Manager) judgeMachines(c model.Config, modules map[string]api.ModuleStatus, pods map[string][]pod, late func(string, bool) bool) {
	v := &m.virtual
	out := map[string]api.VirtualMachineStatus{}
	defer func() {
		m.mu.Lock()
		m.machines = out
		m.mu.Unlock()
	}()
	if !model.RunsMachines(c) {
		late(virtualModule, false)
		return
	}
	k := api.ModuleStatus{State: api.ModuleStateRunning}
	if !v.ready || v.err != nil {
		k.State, k.Message = api.ModuleStateStarting, model.Ptr("Downloading and starting KubeVirt")
		for _, p := range v.pods {
			if s, message, _ := condition(p); s == api.ModuleStateFault {
				k.State, k.Message = s, &message
			}
		}
		if v.err != nil && !errors.Is(v.err, errStarting) {
			// Also while its parts come up one after the other, so it is no fault yet.
			k.State, k.Message = api.ModuleStateStarting, model.Ptr(v.err.Error())
		} else if v.err != nil {
			k.Message = model.Ptr("Kubernetes is starting")
		}
	}
	if late(virtualModule, k.State == api.ModuleStateStarting) {
		k.State = api.ModuleStateFault
		if v.err == nil {
			k.Message = model.Ptr("KubeVirt is still not ready. It is a download of several hundred MB from quay.io, so check that the firewall reaches the internet")
		}
	}
	if m.used != nil {
		var memory int64
		var cpu float64
		for n, u := range m.used {
			if strings.HasPrefix(n, kubevirtNamespace+"/") {
				memory, cpu = memory+u.memory, cpu+u.cpu
			}
		}
		k.MemoryBytes, k.CpuPercent = &memory, &cpu
	}
	modules[virtualModule] = k
	for _, x := range model.Machines(c) {
		if model.Bool(x.Disabled) {
			continue
		}
		s := api.VirtualMachineStatus{State: api.ModuleStateStarting}
		say := func(t string) { s.Message = &t }
		r, there := v.vms[x.Name]
		switch {
		case v.bad[x.Name] != nil:
			s.State = api.ModuleStateFault
			say(sentence(v.bad[x.Name].Error()))
		case v.disk[x.Name] != "":
			say(v.disk[x.Name])
		case k.State == api.ModuleStateFault:
			s.State, s.Message = k.State, k.Message
		case k.State == api.ModuleStateStarting:
			s.Message = k.Message
		case there:
			s.State, s.Message = stateOf(r)
			if t := v.devices[x.Name]; t != "" && s.State == api.ModuleStateRunning {
				s.Message = &t
			}
		}
		if late("machine "+x.Name, s.State == api.ModuleStateStarting && v.disk[x.Name] == "") {
			s.State = api.ModuleStateFault
			if s.Message == nil {
				say("It does not start")
			}
		}
		if p, ok := find(pods[UserNamespace], x.Name); ok {
			if u, ok := m.used[UserNamespace+"/"+p.Metadata.Name]; ok {
				s.MemoryBytes, s.CpuPercent = &u.memory, &u.cpu
			}
		}
		s.Screen = model.Ptr(s.State == api.ModuleStateRunning)
		out[x.Name] = s
	}
}

func sentence(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// stateOf turns what KubeVirt says about a machine into ours.
func stateOf(x vm) (api.ModuleState, *string) {
	why, waits := "", false
	for _, c := range x.Status.Conditions {
		waits = waits || c.Type == "PodScheduled" && c.Status == "False"
		// What Ready says is only that it does not run.
		if c.Type == "Failure" && c.Status == "True" || (c.Type == "PodScheduled" || c.Type == "Synchronized") && c.Status == "False" && why == "" {
			why = c.Message
		}
	}
	say := func(s string) *string {
		if why != "" {
			s += ": " + why
		}
		return &s
	}
	status := x.Status.Printable
	if status == "CrashLoopBackOff" && waits {
		// After a restart of the firewall KubeVirt counts the end of before as a
		// crash, while the devices for machines are not there yet.
		status = "ErrorUnschedulable"
	}
	switch status {
	case "Running", "Migrating":
		return api.ModuleStateRunning, nil
	case "Paused":
		return api.ModuleStateFault, model.Ptr("It is paused, perhaps because the drive of the firewall is full")
	case "Stopping", "Terminating":
		return api.ModuleStateStarting, model.Ptr("Shutting down")
	case "ErrorUnschedulable":
		// Also for a moment after KubeVirt started. It is a fault when it stays so.
		return api.ModuleStateStarting, say("It waits until the firewall has what it needs")
	case "ErrImagePull", "ImagePullBackOff":
		return api.ModuleStateFault, say("KubeVirt cannot be downloaded")
	case "CrashLoopBackOff":
		return api.ModuleStateFault, say("It stops right after it starts")
	case "Stopped", "Provisioning", "Starting", "":
		for _, c := range x.Status.Conditions {
			if c.Type == "Failure" && c.Status == "True" {
				return api.ModuleStateFault, say("It does not start")
			}
		}
		return api.ModuleStateStarting, nil
	default:
		return api.ModuleStateFault, say(x.Status.Printable)
	}
}

// Machines lists the virtual machines.
func (m *Manager) Machines() []api.VirtualMachineStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []api.VirtualMachineStatus{}
	for _, x := range model.Machines(m.config) {
		s, ok := m.machines[x.Name]
		if !ok {
			s.State = api.ModuleStateStarting
		}
		if model.Bool(x.Disabled) {
			s = api.VirtualMachineStatus{State: api.ModuleStateOff}
		}
		s.Name, s.HardwareAddress, s.App = x.Name, model.MachineAddress(x), x.App
		if x.Address != "" {
			s.Address = &x.Address
		}
		out = append(out, s)
	}
	return out
}

// LookMachines lists them for somebody who wants to see what they use.
func (m *Manager) LookMachines() []api.VirtualMachineStatus {
	m.mu.Lock()
	m.look()
	m.mu.Unlock()
	out := m.Machines()
	for i := range out {
		var taken int64
		files, _ := filepath.Glob(filepath.Join(machines.Dir(render.VolumesDir, out[i].Name, "*"), machines.File))
		for _, f := range files {
			taken += machines.TakenBy(f)
		}
		out[i].DiskBytes = &taken
	}
	return out
}

// ErrNotRunning says that a machine has to run first.
var ErrNotRunning = errors.New("this virtual machine does not run now")

func (m *Manager) runningMachine(name string) (*client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	known := slices.ContainsFunc(model.Machines(m.config), func(x api.VirtualMachine) bool { return x.Name == name && !model.Bool(x.Disabled) })
	if m.reach == nil || !known {
		return nil, ErrNotRunning
	}
	return m.reach, nil
}

// RestartMachine starts a machine again. With force it gets no time to shut down.
func (m *Manager) RestartMachine(ctx context.Context, name string, force bool) (err error) {
	// A new one may have nothing to start yet but its download.
	if m.virtual.disks.Again(name) {
		defer m.poke()
		defer func() {
			if errors.Is(err, ErrNotRunning) {
				err = nil
			}
		}()
	}
	c, err := m.runningMachine(name)
	if err != nil {
		return err
	}
	where := resource("VirtualMachineInstance", UserNamespace) + "/" + url.PathEscape(name)
	if force {
		where += "?gracePeriodSeconds=0"
	}
	if err := c.do(ctx, http.MethodDelete, where, nil, nil); errors.Is(err, errNotThere) {
		return ErrNotRunning
	} else if err != nil {
		return err
	}
	m.poke()
	return nil
}

// Screen opens the screen of a machine. Its messages are those of VNC.
func (m *Manager) Screen(ctx context.Context, name string) (*websocket.Conn, error) {
	c, err := m.runningMachine(name)
	if err != nil {
		return nil, err
	}
	conn, err := c.screen(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("the screen does not open: %w", err)
	}
	return conn, nil
}
