package hardware

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/nic"
	"github.com/azrtydxb/Kuvryn-Guard/internal/render"
)

// trimTimer starts fstrim each week.
const trimTimer = "etc/systemd/system/timers.target.wants/fstrim.timer"

// Acceleration tells which help for speed the machine has, and what uses it with c.
// early lists the ports where the network card drops listed senders now.
func (m *Monitor) Acceleration(c model.Config, early []string) []api.HardwareAcceleration {
	var out []api.HardwareAcceleration
	add := func(name api.HardwareAccelerationName, title string, state api.HardwareAccelerationState, found []string, text string) {
		if found == nil {
			found = []string{}
		}
		out = append(out, api.HardwareAcceleration{Name: name, Title: title, State: state, Found: found, Text: text})
	}
	const active, ready, off, missing = api.HardwareAccelerationStateActive, api.HardwareAccelerationStateReady, api.HardwareAccelerationStateOff, api.HardwareAccelerationStateUnavailable

	var ports []string
	features := map[string]map[string]nic.Feature{}
	for _, dir := range m.glob("sys/class/net/*") {
		if name := filepath.Base(dir); isPort(dir) {
			ports = append(ports, name)
			features[name], _ = m.features(name)
		}
	}
	// with returns the ports that have all of the features, and those where they are on.
	with := func(names ...string) (can, on []string) {
		for _, p := range ports {
			has, runs := true, true
			for _, n := range names {
				f, known := features[p][n]
				has, runs = has && (f.On || known && !f.Fixed), runs && f.On
			}
			if has {
				can = append(can, p)
			}
			if runs {
				on = append(on, p)
			}
		}
		return can, on
	}

	if fast := render.FastPathPorts(c); len(fast) > 0 {
		add(api.HardwareAccelerationNameFastPath, "Fast path (nftables flowtable)", active, fast, "Packets of an allowed connection skip the rules and most of Linux. Traffic that is inspected, prioritized or limited takes the normal way")
	} else {
		add(api.HardwareAccelerationNameFastPath, "Fast path (nftables flowtable)", off, nil, "Traffic shaping is on for all ports. The fast path would carry packets past the shaper")
	}
	if can, _ := with(nic.FlowOffload); len(can) > 0 {
		add(api.HardwareAccelerationNameFastPathHardware, "Flow offload to the network card", off, can, "The card has a switch for it, but only few cards forward whole connections by themselves. The firewall does not use it, and the processor forwards on the fast path")
	} else {
		add(api.HardwareAccelerationNameFastPathHardware, "Flow offload to the network card", missing, nil, "No network card here can forward connections by itself. The processor forwards on the fast path")
	}
	switch cards, _ := m.droppers(); {
	case len(early) > 0:
		add(api.HardwareAccelerationNameEarlyDrop, "Early drop in the driver (XDP)", active, early, "Packets of listed senders are dropped before Linux handles them")
	case len(cards) > 0:
		add(api.HardwareAccelerationNameEarlyDrop, "Early drop in the driver (XDP)", ready, cards, "Starts with threat blocking, on ports that only carry the internet")
	default:
		add(api.HardwareAccelerationNameEarlyDrop, "Early drop in the driver (XDP)", missing, nil, "No driver of the network cards here can do it. The firewall rules drop listed senders")
	}
	if can, on := with(nic.Gro, nic.Checksum); len(on) > 0 {
		add(api.HardwareAccelerationNameSegmentation, "Checksums and segmentation (GRO, TSO)", active, on, "The card checks packets, and Linux handles many of a connection as one. The card splits them again, or Linux does where the driver leaves TSO off, as for many Realtek cards")
	} else if len(can) > 0 {
		add(api.HardwareAccelerationNameSegmentation, "Checksums and segmentation (GRO, TSO)", off, can, "The driver has it switched off")
	} else {
		add(api.HardwareAccelerationNameSegmentation, "Checksums and segmentation (GRO, TSO)", missing, nil, "The network cards leave this to the processor")
	}
	var queues []string
	for _, p := range ports {
		if q, _ := filepath.Glob(m.path("sys/class/net/" + p + "/queues/rx-*")); len(q) > 1 {
			queues = append(queues, fmt.Sprintf("%s (%d)", p, len(q)))
		}
	}
	if len(queues) > 0 {
		add(api.HardwareAccelerationNameQueues, "Receive queues (RSS)", active, queues, "The card spreads connections over the cores. Linux does it for ports with fewer than four queues and for PPPoE (RPS)")
	} else {
		add(api.HardwareAccelerationNameQueues, "Receive queues (RSS)", missing, nil, "The network cards have one queue. Linux spreads connections over the cores (RPS)")
	}
	if can, on := with(nic.GroUDP); len(on) > 0 {
		add(api.HardwareAccelerationNameUdpGro, "UDP receive offload (GRO)", active, on, "Linux forwards many UDP packets of a connection as one, such as those of QUIC and WireGuard. Ports with one receive queue go without, because it is slower there")
	} else if len(can) > 0 {
		add(api.HardwareAccelerationNameUdpGro, "UDP receive offload (GRO)", off, can, "Left off for network cards with one receive queue, where it makes UDP slower")
	} else {
		add(api.HardwareAccelerationNameUdpGro, "UDP receive offload (GRO)", missing, nil, "This kernel does not join UDP packets")
	}

	flags := m.flags()
	var ciphers []string
	for _, f := range []string{"aes", "pclmulqdq", "pmull", "sha_ni", "sha2", "vaes", "avx2", "avx512f"} {
		if slices.Contains(flags, f) {
			ciphers = append(ciphers, f)
		}
	}
	if slices.Contains(flags, "aes") {
		add(api.HardwareAccelerationNameCrypto, "Encryption in the processor (AES)", active, ciphers, "IPsec, OpenVPN and TLS use it. WireGuard uses the vector instructions")
	} else {
		add(api.HardwareAccelerationNameCrypto, "Encryption in the processor (AES)", missing, ciphers, "WireGuard is the fastest VPN on this processor")
	}
	tunnels := slices.ContainsFunc(c.Interfaces, func(i api.Interface) bool { return i.Type == api.InterfaceTypeIpsec })
	if can, on := with(nic.IPsecOffload); len(on) > 0 && tunnels {
		add(api.HardwareAccelerationNameIpsecOffload, "IPsec in the network card", active, on, "The card encrypts tunnels that go through it, with ciphers that it knows")
	} else if len(on) > 0 {
		add(api.HardwareAccelerationNameIpsecOffload, "IPsec in the network card", ready, on, "Starts with an IPsec tunnel")
	} else if len(can) > 0 {
		add(api.HardwareAccelerationNameIpsecOffload, "IPsec in the network card", off, can, "The driver has it switched off")
	} else {
		add(api.HardwareAccelerationNameIpsecOffload, "IPsec in the network card", missing, nil, "No network card here does it. The processor encrypts")
	}
	state := ready
	if c.Ips != nil && model.Bool(c.Ips.Enabled) {
		state = active
	}
	switch {
	case slices.Contains(flags, "ssse3"):
		add(api.HardwareAccelerationNamePatternMatching, "Pattern matching (Hyperscan)", state, []string{vector(flags)}, "Intrusion prevention looks for all patterns at once with the vector instructions of the processor")
	case slices.Contains(flags, "asimd"):
		add(api.HardwareAccelerationNamePatternMatching, "Pattern matching (Vectorscan)", state, []string{"asimd"}, "Intrusion prevention looks for all patterns at once with the vector instructions of the processor")
	default:
		add(api.HardwareAccelerationNamePatternMatching, "Pattern matching (Hyperscan)", missing, nil, "This processor lacks the vector instructions. Intrusion prevention works, but slower")
	}
	if m.virtualizes() {
		state = ready
		if len(model.List(c.VirtualMachines)) > 0 {
			state = active
		}
		add(api.HardwareAccelerationNameVirtualization, "Hardware virtualization (KVM)", state, nil, "Virtual machines run at almost full speed, with a network queue for each of their processors")
	} else {
		add(api.HardwareAccelerationNameVirtualization, "Hardware virtualization (KVM)", missing, nil, m.noMachines(0))
	}
	var drives []string
	for _, dir := range m.glob("sys/block/*") {
		if exists(dir+"/device") && integer(dir+"/queue/discard_max_bytes") > 0 {
			drives = append(drives, filepath.Base(dir))
		}
	}
	switch _, err := os.Lstat(m.path(trimTimer)); {
	case len(drives) == 0:
		add(api.HardwareAccelerationNameTrim, "TRIM for SSDs", missing, nil, "No drive here supports it")
	case err == nil:
		add(api.HardwareAccelerationNameTrim, "TRIM for SSDs", active, drives, "Each week the drive learns what is free, which keeps writing fast")
	default:
		add(api.HardwareAccelerationNameTrim, "TRIM for SSDs", off, drives, "The weekly timer fstrim.timer is not enabled")
	}

	var sleeps []string
	for _, dir := range m.glob("sys/devices/system/cpu/cpu0/cpuidle/state*") {
		if name := text(dir + "/name"); name != "" && name != "POLL" {
			sleeps = append(sleeps, fmt.Sprintf("%s (%d µs)", name, integer(dir+"/latency")))
		}
	}
	quick := c.System.PowerProfile != nil && *c.System.PowerProfile == api.SystemPowerProfileLowLatency
	switch {
	case quick:
		add(api.HardwareAccelerationNameIdle, "Low-latency power profile", active, sleeps, "Cores only use sleep states that they leave within 2 µs, and keep their clock high")
	case len(sleeps) > 0:
		add(api.HardwareAccelerationNameIdle, "Low-latency power profile", off, sleeps, "The power profile is balanced. A packet after a pause waits until a core wakes up, for the time shown with each sleep state")
	default:
		add(api.HardwareAccelerationNameIdle, "Low-latency power profile", missing, nil, "Linux does not control the sleep states here, as in most virtual machines")
	}
	return out
}

// offloads lists what the card of a port and its driver can take over.
// Whether XDP is in use is for the caller to add, because threat blocking knows.
func (m *Monitor) offloads(port string, queues int, droppers []string) []api.HardwareOffload {
	const active, available, unavailable = api.HardwareOffloadStateActive, api.HardwareOffloadStateAvailable, api.HardwareOffloadStateUnavailable
	features, _ := m.features(port)
	of := func(name api.HardwareOffloadName, feature string) api.HardwareOffload {
		f, known := features[feature]
		switch {
		case f.On:
			return api.HardwareOffload{Name: name, State: active}
		case known && !f.Fixed:
			return api.HardwareOffload{Name: name, State: available}
		}
		return api.HardwareOffload{Name: name, State: unavailable}
	}
	rss, xdp := unavailable, unavailable
	if queues > 1 {
		rss = active
	}
	if slices.Contains(droppers, port) {
		xdp = available
	}
	flow := of(api.HardwareOffloadNameFlowOffload, nic.FlowOffload)
	if flow.State == active {
		flow.State = available // the card is ready, but the firewall gives it no connections
	}
	functions := unavailable
	if at := m.path("sys/class/net/" + port + "/device/sriov_"); integer(at+"numvfs") > 0 {
		functions = active
	} else if integer(at+"totalvfs") > 0 {
		functions = available
	}
	return []api.HardwareOffload{
		{Name: api.HardwareOffloadNameRss, State: rss},
		of(api.HardwareOffloadNameChecksum, nic.Checksum), of(api.HardwareOffloadNameTso, nic.Tso),
		of(api.HardwareOffloadNameGro, nic.Gro), of(api.HardwareOffloadNameUdpGro, nic.GroUDP),
		{Name: api.HardwareOffloadNameXdp, State: xdp},
		of(api.HardwareOffloadNameIpsec, nic.IPsecOffload), flow,
		{Name: api.HardwareOffloadNameSriov, State: functions},
	}
}

// vector names the widest vector instructions of the processor.
func vector(flags []string) string {
	for _, f := range []string{"avx512bw", "avx2"} {
		if slices.Contains(flags, f) {
			return f
		}
	}
	return "ssse3"
}

// flags lists the instructions that the processor has beyond the basic ones.
func (m *Monitor) flags() []string {
	key := "flags"
	if runtime.GOARCH == "arm64" {
		key = "Features"
	}
	b, _ := os.ReadFile(m.path("proc/cpuinfo"))
	for l := range strings.Lines(string(b)) {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == key {
			return strings.Fields(v)
		}
	}
	return nil
}

// flow says which flow control is in force.
func flow(port string) *api.HardwarePortFlowControl {
	p, err := nic.Flow(port)
	if err != nil {
		return nil
	}
	return model.Ptr(map[[2]bool]api.HardwarePortFlowControl{
		{false, false}: api.HardwarePortFlowControlOff, {true, true}: api.HardwarePortFlowControlOn,
		{true, false}: api.HardwarePortFlowControlReceive, {false, true}: api.HardwarePortFlowControlSend,
	}[[2]bool{p.Receive, p.Send}])
}
