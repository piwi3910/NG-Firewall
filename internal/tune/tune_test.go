package tune

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/nic"
)

func machine(t *testing.T, files map[string]string) *Tuner {
	t.Helper()
	x := New(filepath.Join(t.TempDir(), "tune.json"))
	x.root, x.cpus = t.TempDir(), 4
	for name, s := range files {
		f := filepath.Join(x.root, name)
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	x.flow = func(string) (nic.Pause, error) { return nic.Pause{}, errors.New("not asked for") }
	x.feature = func(string, string, bool) error { return nil }
	x.setMTU = func(name string, mtu int) error {
		return x.write("sys/class/net/"+name+"/mtu", strconv.Itoa(mtu))
	}
	return x
}

// Each wish restarts the link, so it must reach the card only once, also after a
// restart of the service and when the other end did not agree.
func TestFlowControlIsAskedForOnce(t *testing.T) {
	x := machine(t, map[string]string{"sys/class/net/eth0/ifindex": "2", "sys/class/net/eth0/carrier": "1"})
	now := nic.Pause{Auto: true, Receive: true, Send: true}
	var asked []nic.Pause
	hook := func(x *Tuner) {
		x.flow = func(string) (nic.Pause, error) { return now, nil }
		x.setFlow = func(_ string, p nic.Pause) error { asked = append(asked, p); return nil }
	}
	hook(x)
	c := model.Config{Interfaces: []api.Interface{{Name: "eth0", Type: api.InterfaceTypeEthernet}}}
	follow := func() { t.Helper(); x.Follow(context.Background(), c); x.Follow(context.Background(), c) }
	follow()
	if len(asked) != 0 {
		t.Fatal("changed a port without a setting")
	}
	c.Interfaces[0].FlowControl = model.Ptr(api.InterfaceFlowControlReceive)
	follow()
	again := New(x.record)
	again.root = x.root
	x = again
	hook(x)
	follow()
	if !slices.Equal(asked, []nic.Pause{{Auto: true, Receive: true}}) {
		t.Fatalf("asked for %+v", asked)
	}
	// The same port, but another card.
	if err := x.write("sys/class/net/eth0/ifindex", "9"); err != nil {
		t.Fatal(err)
	}
	follow()
	if len(asked) != 2 {
		t.Errorf("a new card was asked %d times", len(asked)-1)
	}
	// What is there already needs no restart of the link.
	now = nic.Pause{Auto: true}
	c.Interfaces[0].FlowControl = model.Ptr(api.InterfaceFlowControlOff)
	follow()
	if len(asked) != 2 {
		t.Error("restarted the link for what it had already")
	}
}

func TestUDPIsJoinedWithSeveralQueues(t *testing.T) {
	x := machine(t, map[string]string{"sys/class/net/eth0/ifindex": "2", "sys/class/net/eth0/queues/rx-0/x": "", "sys/class/net/eth0/queues/rx-1/x": "",
		"sys/class/net/eth1/ifindex": "3", "sys/class/net/eth1/queues/rx-0/x": ""})
	var got []string
	x.feature = func(port, name string, on bool) error { got = append(got, port+" "+name); return nil }
	c := model.Config{Interfaces: []api.Interface{{Name: "eth0", Type: api.InterfaceTypeEthernet}, {Name: "eth1", Type: api.InterfaceTypeEthernet}}}
	x.Follow(context.Background(), c)
	x.Follow(context.Background(), c)
	if !slices.Equal(got, []string{"eth0 " + nic.GroUDP}) {
		t.Errorf("joined %q", got)
	}
}

func TestSizesFollow(t *testing.T) {
	x := machine(t, map[string]string{"sys/class/net/eth0/mtu": "1500", "sys/class/net/eth0.5/mtu": "1500"})
	c := model.Config{Interfaces: []api.Interface{
		{Name: "eth0.5", Type: api.InterfaceTypeVlan, Parent: model.Ptr("eth0"), Mtu: model.Ptr(9000)}, {Name: "eth0", Type: api.InterfaceTypeEthernet}}}
	for _, want := range []string{"9000", "1500"} {
		x.Follow(context.Background(), c)
		for _, name := range []string{"eth0", "eth0.5"} {
			if got := x.read("sys/class/net/" + name + "/mtu"); got != want {
				t.Errorf("%s has %s, want %s", name, got, want)
			}
		}
		c.Interfaces[0].Mtu = nil
	}
}

func TestInterruptsOnOneProcessorAreSpread(t *testing.T) {
	files := map[string]string{"sys/class/net/eth0/ifindex": "2"}
	for _, n := range []string{"30", "31", "32"} {
		files["sys/class/net/eth0/device/msi_irqs/"+n] = "msix"
		files["proc/irq/"+n+"/eth0-rx/x"] = ""
		files["proc/irq/"+n+"/effective_affinity_list"] = "0\n"
		files["proc/irq/"+n+"/smp_affinity_list"] = "0-3\n"
	}
	x := machine(t, files)
	c := model.Config{Interfaces: []api.Interface{{Name: "eth0", Type: api.InterfaceTypeEthernet}}}
	x.Follow(context.Background(), c)
	if a, b := x.read("proc/irq/30/smp_affinity_list"), x.read("proc/irq/32/smp_affinity_list"); a != "0" || b != "2" {
		t.Errorf("interrupts are at %s and %s", a, b)
	}
}

func TestPowerProfile(t *testing.T) {
	const freq, policy = "sys/devices/system/cpu/cpu0/cpufreq/", "sys/module/pcie_aspm/parameters/policy"
	x := machine(t, map[string]string{"dev/cpu_dma_latency": "", freq + "scaling_governor": "powersave", freq + "energy_performance_preference": "balance_performance", policy: "[default]"})
	c := model.Config{}
	x.Follow(context.Background(), c)
	if got := x.read(freq + "energy_performance_preference"); got != "balance_performance" {
		t.Errorf("without a profile, the hint became %s", got)
	}
	for _, s := range []struct {
		profile              api.SystemPowerProfile
		governor, hint, link string
	}{{api.SystemPowerProfileLowLatency, "performance", "performance", "performance"}, {api.SystemPowerProfileBalanced, "powersave", "default", "default"}} {
		c.System.PowerProfile = &s.profile
		x.Follow(context.Background(), c)
		if a, b, d := x.read(freq+"scaling_governor"), x.read(freq+"energy_performance_preference"), x.read(policy); a != s.governor || b != s.hint || d != s.link {
			t.Errorf("%s: %s, %s, %s", s.profile, a, b, d)
		}
		if (x.awake != nil) != (s.profile == api.SystemPowerProfileLowLatency) {
			t.Errorf("%s: the processor may sleep: %v", s.profile, x.awake == nil)
		}
	}
}

// Each change resets the card, so it comes only when the number is another one.
func TestVirtualFunctions(t *testing.T) {
	const file = "sys/class/net/sfp/device/sriov_numvfs"
	x := machine(t, map[string]string{"sys/class/net/sfp/ifindex": "2", "sys/class/net/old/ifindex": "3", file: "0"})
	c := model.Config{Interfaces: []api.Interface{{Name: "sfp", Type: api.InterfaceTypeEthernet}, {Name: "old", Type: api.InterfaceTypeEthernet, VirtualFunctions: model.Ptr(2)}}}
	stamp := func() int64 {
		i, err := os.Stat(x.path(file))
		if err != nil {
			t.Fatal(err)
		}
		return i.ModTime().UnixNano()
	}
	before := stamp()
	x.Follow(context.Background(), c)
	if stamp() != before {
		t.Error("reset a card that has none")
	}
	for _, n := range []*int{model.Ptr(4), model.Ptr(2), nil} {
		c.Interfaces[0].VirtualFunctions = n
		x.Follow(context.Background(), c)
		want := "0"
		if n != nil {
			want = strconv.Itoa(*n)
		}
		if got := x.read(file); got != want {
			t.Errorf("has %s functions, want %s", got, want)
		}
		before = stamp()
		x.Follow(context.Background(), c)
		if stamp() != before {
			t.Error("reset the card again")
		}
	}
	if x.read("sys/class/net/old/device/sriov_numvfs") != "" {
		t.Error("asked a card that has none")
	}
}
