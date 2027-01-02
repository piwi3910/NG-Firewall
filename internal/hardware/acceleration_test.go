package hardware

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/nic"
)

func TestAcceleration(t *testing.T) {
	x, m := bare(t)
	state := func(c model.Config, early ...string) string {
		var out []string
		for _, a := range m.Acceleration(c, early) {
			if a.Text == "" || a.Title == "" {
				t.Errorf("%s explains nothing", a.Name)
			}
			out = append(out, fmt.Sprintf("%s=%s", a.Name, a.State))
		}
		return strings.Join(out, " ")
	}
	x.put(map[string]string{"proc/cpuinfo": "processor: 0\n"})
	m.features = func(string) (map[string]nic.Feature, error) { return nil, nil }
	c := model.Config{Interfaces: []api.Interface{{Name: "eth0", Type: api.InterfaceTypeEthernet}}, Shaping: &[]api.Shaping{{Interface: "eth0", DownloadMbit: 100}}}
	for _, s := range strings.Fields(state(c)) {
		if !strings.HasSuffix(s, "=unavailable") && s != "fast-path=off" {
			t.Errorf("a bare machine has %s", s)
		}
	}

	m.features = func(string) (map[string]nic.Feature, error) {
		on := nic.Feature{On: true}
		return map[string]nic.Feature{nic.Gro: on, nic.Tso: on, nic.Checksum: on, nic.GroUDP: {}, nic.IPsecOffload: on, nic.FlowOffload: {Fixed: true}}, nil
	}
	flags := "flags\t: fpu ssse3 aes vaes\n"
	if runtime.GOARCH == "arm64" {
		flags = "Features\t: asimd aes\n"
	}
	x.put(map[string]string{
		"proc/cpuinfo": flags, "dev/kvm": "", "sys/class/net/eth0/queues/rx-0/rps_cpus": "0", "sys/class/net/eth0/queues/rx-1/rps_cpus": "0",
		"sys/block/sda/queue/discard_max_bytes": "1024\n", "sys/block/sda/device/model": "x\n", trimTimer: "",
		"sys/devices/system/cpu/cpu0/cpuidle/state1/name": "C1\n", "sys/devices/system/cpu/cpu0/cpuidle/state1/latency": "1\n",
	})
	low := api.SystemPowerProfileLowLatency
	c = model.Config{
		System: api.System{PowerProfile: &low}, Ips: &api.Ips{Enabled: model.Ptr(true)}, VirtualMachines: &[]api.VirtualMachine{{}},
		Interfaces: []api.Interface{{Name: "eth0", Type: api.InterfaceTypeEthernet}, {Name: "office", Type: api.InterfaceTypeIpsec}},
	}
	const want = "fast-path=active fast-path-hardware=unavailable early-drop=active segmentation=active queues=active udp-gro=off crypto=active ipsec-offload=active pattern-matching=active virtualization=active trim=active idle=active"
	if got := state(c, "eth0"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
