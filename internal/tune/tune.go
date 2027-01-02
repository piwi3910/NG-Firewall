// Package tune keeps the machine set up for speed and low latency: flow control and
// packet size of the ports, the interrupts of the network cards, and how deep the
// processor may sleep.
package tune

import (
	"context"
	"encoding/binary"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/nic"
	"github.com/azrtydxb/Kuvryn-Guard/internal/store"
)

const (
	normal = 1500
	// wake is how many millionths of a second a processor may need to wake up with the
	// profile for low latency. The first sleep state (C1) takes about one.
	wake = 2
)

// Tuner follows the running configuration.
type Tuner struct {
	root    string // instead of /, for tests
	record  string
	flow    func(port string) (nic.Pause, error)
	setFlow func(port string, p nic.Pause) error
	setMTU  func(port string, mtu int) error
	feature func(port, name string, on bool) error
	cpus    int

	asked    map[string]string // flow control that was asked for, by port and its number
	sized    map[string]bool   // interfaces that got another size than the normal one
	spread   map[string]bool   // cards whose interrupts were looked at
	joined   map[string]bool   // cards that were told to join UDP packets
	awake    *os.File          // open while the processor must not sleep deeply
	governor string            // what to go back to
	quick    bool
	refused  map[string]bool // numbers of virtual functions that a port could not make
}

// New makes a tuner. record is a file that is gone after a restart of the machine.
func New(record string) *Tuner {
	t := &Tuner{root: "/", record: record, flow: nic.Flow, setFlow: nic.SetFlow, setMTU: nic.SetMTU, feature: nic.Set, cpus: runtime.NumCPU(),
		asked: map[string]string{}, sized: map[string]bool{}, spread: map[string]bool{}, joined: map[string]bool{}, refused: map[string]bool{}}
	_ = store.ReadJSON(record, &t.asked) // the first time there is none
	if t.asked == nil {
		t.asked = map[string]string{}
	}
	return t
}

func (t *Tuner) path(name string) string { return filepath.Join(t.root, name) }

func (t *Tuner) read(name string) string {
	b, _ := os.ReadFile(t.path(name))
	return strings.TrimSpace(string(b))
}

func (t *Tuner) write(name, value string) error {
	return os.WriteFile(t.path(name), []byte(value), 0o644)
}

// Follow puts c in force. It reads a few small files when nothing changed.
func (t *Tuner) Follow(_ context.Context, c model.Config) {
	t.power(c.System.PowerProfile != nil && *c.System.PowerProfile == api.SystemPowerProfileLowLatency)
	t.sizes(c)
	for _, i := range c.Interfaces {
		if i.Type != api.InterfaceTypeEthernet {
			continue
		}
		number := t.read("sys/class/net/" + i.Name + "/ifindex")
		if number == "" {
			continue
		}
		t.functions(i)
		if i.FlowControl != nil {
			t.pause(i.Name, number, *i.FlowControl)
		}
		key := i.Name + " " + number
		if !t.spread[key] && t.interrupts(i.Name) {
			t.spread[key] = true
		}
		if !t.joined[key] {
			t.joined[key] = true
			t.join(i.Name)
		}
	}
}

// functions lets the card of a port make its virtual functions. Linux only takes another
// number after all are gone, and the port connects again each time.
func (t *Tuner) functions(i api.Interface) {
	file := "sys/class/net/" + i.Name + "/device/sriov_numvfs"
	now, err := strconv.Atoi(t.read(file))
	if err != nil {
		return // the card has none
	}
	want := 0
	if i.VirtualFunctions != nil {
		want = *i.VirtualFunctions
	}
	key := i.Name + " " + strconv.Itoa(want)
	if now == want || t.refused[key] {
		return
	}
	if now > 0 {
		err = t.write(file, "0")
	}
	if err == nil && want > 0 {
		err = t.write(file, strconv.Itoa(want))
	}
	if err != nil {
		t.refused[key] = true
		slog.Warn("cannot make virtual functions", "port", i.Name, "number", want, "error", err)
	}
}

// join lets Linux handle UDP packets of a connection together, as it does with TCP. With
// several queues that made UDP half as fast again, and with one queue a bit slower
// (test/speed). Programs and intrusion prevention still get each packet by itself.
func (t *Tuner) join(port string) {
	if q, _ := filepath.Glob(t.path("sys/class/net/" + port + "/queues/rx-*")); len(q) < 2 {
		return
	}
	if err := t.feature(port, nic.GroUDP, true); err != nil {
		slog.Debug("UDP packets are not joined", "port", port, "error", err)
	}
}

// pause asks for flow control, once for each card and wish. What is in force depends
// on the other end too, and a port connects again when it asks, so it must not ask
// only because the other end did not agree.
func (t *Tuner) pause(port, number string, want api.InterfaceFlowControl) {
	wish := number + " " + string(want)
	if t.asked[port] == wish {
		return
	}
	now, err := t.flow(port)
	if err == nil {
		p := nic.Pause{
			Auto:    now.Auto,
			Receive: want == api.InterfaceFlowControlOn || want == api.InterfaceFlowControlReceive,
			Send:    want == api.InterfaceFlowControlOn || want == api.InterfaceFlowControlSend,
		}
		// Without a link nothing is in force yet, which says nothing about the wish.
		if p != now || t.read("sys/class/net/"+port+"/carrier") != "1" {
			err = t.setFlow(port, p)
		}
	}
	if err != nil {
		slog.Warn("cannot set flow control", "port", port, "want", want, "error", err)
	}
	t.asked[port] = wish
	if err := store.WriteJSON(t.record, t.asked); err != nil {
		slog.Debug("cannot keep what flow control was asked for", "error", err)
	}
}

// sizes corrects the packet size of interfaces. networkd sets it when an interface
// starts, but a bridge shrinks with a new member and a port does not grow when a VLAN
// comes later.
func (t *Tuner) sizes(c model.Config) {
	want := model.MTUs(c)
	for name := range t.sized {
		if want[name] == 0 {
			want[name] = normal
			delete(t.sized, name)
		}
	}
	// What carries others comes first, because a VLAN is at most as large as its port.
	order := []api.InterfaceType{api.InterfaceTypeEthernet, api.InterfaceTypeBond, api.InterfaceTypeBridge, api.InterfaceTypeVlan}
	for _, kind := range order {
		for _, i := range c.Interfaces {
			mtu := want[i.Name]
			if i.Type != kind || mtu == 0 {
				continue
			}
			if mtu != normal {
				t.sized[i.Name] = true
			}
			if now, err := strconv.Atoi(t.read("sys/class/net/" + i.Name + "/mtu")); err == nil && now != mtu {
				if err := t.setMTU(i.Name, mtu); err != nil {
					slog.Debug("cannot set the packet size", "interface", i.Name, "mtu", mtu, "error", err)
				}
			}
		}
	}
}

// interrupts gives each queue of a card a processor of its own when all of them went to
// the same one, which is how Linux starts on many ARM boards. It reports whether the
// card has interrupts to look at, because some only get them with a link.
func (t *Tuner) interrupts(port string) bool {
	all, _ := filepath.Glob(t.path("sys/class/net/" + port + "/device/msi_irqs/*"))
	if len(all) == 0 {
		return t.read("sys/class/net/"+port+"/carrier") == "1"
	}
	var irqs []string
	at := map[string]bool{}
	for _, f := range all {
		n := filepath.Base(f)
		// An interrupt without a handler has only the files that say where it may go.
		if x, _ := filepath.Glob(t.path("proc/irq/" + n + "/" + port + "*")); len(x) == 0 {
			continue
		}
		irqs = append(irqs, n)
		at[t.read("proc/irq/"+n+"/effective_affinity_list")] = true
	}
	if len(irqs) == 0 {
		return false
	}
	if len(irqs) < 2 || len(at) != 1 || t.cpus < 2 {
		return true
	}
	slices.SortFunc(irqs, func(a, b string) int { x, _ := strconv.Atoi(a); y, _ := strconv.Atoi(b); return x - y })
	for k, n := range irqs {
		if err := t.write("proc/irq/"+n+"/smp_affinity_list", strconv.Itoa(k%t.cpus)); err != nil {
			slog.Debug("an interrupt stays where it is", "port", port, "interrupt", n, "error", err)
		}
	}
	return true
}

// power keeps the processor and PCI Express ready, or lets Linux decide again.
func (t *Tuner) power(quick bool) {
	if quick == t.quick {
		return
	}
	t.quick = quick
	governor, hint, links := "", "default", "default"
	if quick {
		// Linux keeps the wish for as long as the file is open.
		f, err := os.OpenFile(t.path("dev/cpu_dma_latency"), os.O_WRONLY, 0)
		if err == nil {
			_, err = f.Write(binary.NativeEndian.AppendUint32(nil, wake))
		}
		if err != nil {
			slog.Warn("cannot keep the processor awake", "error", err)
		}
		t.awake = f
		t.governor = t.read("sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
		governor, hint, links = "performance", "performance", "performance"
	} else {
		if t.awake != nil {
			_ = t.awake.Close()
			t.awake = nil
		}
		governor = t.governor
		if governor == "performance" {
			// Left by this service before it started again.
			for _, g := range []string{"powersave", "schedutil", "ondemand"} {
				if slices.Contains(strings.Fields(t.read("sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors")), g) {
					governor = g
					break
				}
			}
		}
	}
	dirs, _ := filepath.Glob(t.path("sys/devices/system/cpu/cpu[0-9]*/cpufreq"))
	for _, dir := range dirs {
		set := func(name, value string) {
			if _, err := os.Stat(filepath.Join(dir, name)); err != nil || value == "" {
				return
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o644); err != nil {
				slog.Debug("cannot change the clock of the processor", "file", filepath.Join(dir, name), "error", err)
			}
		}
		// A processor that takes hints refuses them while the governor is performance.
		if quick {
			set("energy_performance_preference", hint)
			set("scaling_governor", governor)
		} else {
			set("scaling_governor", governor)
			set("energy_performance_preference", hint)
		}
	}
	if err := t.write("sys/module/pcie_aspm/parameters/policy", links); err != nil && !os.IsNotExist(err) {
		slog.Debug("the firmware decides about the power of PCI Express", "error", err)
	}
}
