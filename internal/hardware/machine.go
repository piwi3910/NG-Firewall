package hardware

import (
	"cmp"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// placeholder reports what makers write when they did not fill something in.
func placeholder(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	switch l {
	case "", "none", "default string", "system product name", "system manufacturer", "system serial number", "not specified", "not applicable", "unknown", "n/a", "0", "0123456789", "123456789", "undefined":
		return true
	}
	return strings.HasPrefix(l, "to be filled") || strings.Trim(l, "0") == "" || strings.Trim(l, "f") == ""
}

func (m *Monitor) readFixed() *fixed {
	f := &fixed{modules: []api.HardwareMemoryModule{}}
	dmi := func(name string) *string {
		if s := text(m.path("sys/class/dmi/id/" + name)); !placeholder(s) {
			return &s
		}
		return nil
	}
	x := &f.machine
	x.Vendor, x.Product, x.Serial, x.Board = dmi("sys_vendor"), dmi("product_name"), dmi("product_serial"), dmi("board_name")
	x.Firmware, x.FirmwareDate = dmi("bios_version"), dmi("bios_date")
	if x.Product == nil {
		// Small boards say it here.
		x.Product, x.Serial = some(text(m.path("proc/device-tree/model"))), some(text(m.path("proc/device-tree/serial-number")))
	}
	x.Kernel = text(m.path("proc/sys/kernel/osrelease"))
	if l := m.glob("sys/firmware/efi/efivars/SecureBoot-*"); len(l) > 0 {
		if b, err := os.ReadFile(l[0]); err == nil && len(b) == 5 {
			on := b[4] == 1
			x.SecureBoot = &on
		}
	}
	m.readProcessor(f)
	if b, err := os.ReadFile(m.path("sys/firmware/dmi/tables/DMI")); err == nil {
		f.modules = memoryModules(b)
	}
	return f
}

func (m *Monitor) readProcessor(f *fixed) {
	p := &f.processor
	sockets, cores := map[string]bool{}, map[string]bool{}
	for _, dir := range m.glob("sys/devices/system/cpu/cpu[0-9]*/topology") {
		s := text(dir + "/physical_package_id")
		sockets[s], cores[s+" "+text(dir+"/die_id")+" "+text(dir+"/cluster_id")+" "+text(dir+"/core_id")] = true, true
	}
	p.Sockets, p.Cores = some(len(sockets)), some(len(cores))
	b, _ := os.ReadFile(m.path("proc/cpuinfo"))
	for l := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "model name":
			p.Model = some(v)
		case "flags":
			if slices.Contains(strings.Fields(v), "hypervisor") {
				f.machine.Virtual = true
			}
		}
	}
	if f.machine.Vendor != nil && slices.Contains([]string{"QEMU", "VMware, Inc.", "Xen", "innotek GmbH"}, *f.machine.Vendor) {
		f.machine.Virtual = true
	}
	highest := int64(0)
	for _, x := range m.glob("sys/devices/system/cpu/cpu[0-9]*/cpufreq/cpuinfo_max_freq") {
		highest = max(highest, integer(x)/1000)
	}
	p.MaxMegahertz = some(int(highest))
}

var memoryTypes = map[byte]string{0x18: "DDR3", 0x1a: "DDR4", 0x1b: "LPDDR", 0x1c: "LPDDR2", 0x1d: "LPDDR3", 0x1e: "LPDDR4", 0x22: "DDR5", 0x23: "LPDDR5"}

// memoryModules reads the tables of the firmware (SMBIOS, structure 17).
func memoryModules(b []byte) []api.HardwareMemoryModule {
	out := []api.HardwareMemoryModule{}
	for len(b) >= 4 {
		kind, length := b[0], int(b[1])
		if length < 4 || length > len(b) {
			break
		}
		s := b[:length]
		// Texts follow, each with a zero at its end, and one more after the last.
		rest, end := b[length:], 0
		for end+1 < len(rest) && (rest[end] != 0 || rest[end+1] != 0) {
			end++
		}
		texts := strings.Split(string(rest[:end]), "\x00")
		b = rest[min(len(rest), end+2):]
		if kind == 127 {
			break
		}
		if kind != 17 || length < 0x15 {
			continue
		}
		word := func(at int) int64 {
			if at+2 > length {
				return 0
			}
			return int64(binary.LittleEndian.Uint16(s[at:]))
		}
		label := func(at int) string {
			if at >= length || s[at] == 0 || int(s[at]) > len(texts) {
				return ""
			}
			if t := strings.TrimSpace(texts[s[at]-1]); !placeholder(t) {
				return t
			}
			return ""
		}
		size := word(0x0c)
		switch {
		case size == 0 || size == 0xffff:
			continue // an empty slot
		case size == 0x7fff && length >= 0x20:
			size = int64(binary.LittleEndian.Uint32(s[0x1c:])&0x7fffffff) << 20
		case size&0x8000 != 0:
			size = size & 0x7fff << 10
		default:
			size <<= 20
		}
		speed := word(0x20)
		if speed == 0 || speed == 0xffff {
			speed = word(0x15)
		}
		out = append(out, api.HardwareMemoryModule{Slot: cmp.Or(label(0x10), "slot "+strconv.Itoa(len(out)+1)), Size: size, Type: some(memoryTypes[s[0x12]]),
			Megatransfers: some(int(speed)), Vendor: some(label(0x17)), Part: some(label(0x1a))})
	}
	return out
}

// counters are numbers that only grow. Two of them make a speed.
type counters struct {
	at      time.Time
	threads map[string][8]float64 // cpu for all, cpu0 and so on
	disks   map[string][3]float64 // bytes read and written, milliseconds of work
	ports   map[string]portCounters
	procs   map[int]process
	energy  map[string]float64
}

type process struct {
	name   string
	ticks  float64
	memory int64
	linux  bool
}

func (m *Monitor) count(now time.Time) *counters {
	c := &counters{at: now, threads: map[string][8]float64{}, disks: map[string][3]float64{}, ports: map[string]portCounters{}, procs: map[int]process{}, energy: map[string]float64{}}
	b, _ := os.ReadFile(m.path("proc/stat"))
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 9 || !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		var v [8]float64
		for i := range v {
			v[i], _ = strconv.ParseFloat(f[i+1], 64)
		}
		c.threads[f[0]] = v
	}
	b, _ = os.ReadFile(m.path("proc/diskstats"))
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) >= 13 {
			read, _ := strconv.ParseFloat(f[5], 64)
			written, _ := strconv.ParseFloat(f[9], 64)
			busy, _ := strconv.ParseFloat(f[12], 64)
			c.disks[f[2]] = [3]float64{read * 512, written * 512, busy}
		}
	}
	for _, dir := range m.glob("sys/class/powercap/intel-rapl:[0-9]*") {
		// The parts of a processor have a second number.
		if strings.Count(filepath.Base(dir), ":") == 1 {
			if v, ok := number(dir + "/energy_uj"); ok {
				c.energy[text(dir+"/name")] = v / 1e6
			}
		}
	}
	// Reading every program is the most work, so only when somebody watches.
	if now.Sub(m.asked) < watched {
		m.countProcesses(c)
	}
	return c
}

func (m *Monitor) countProcesses(c *counters) {
	dirs, _ := os.ReadDir(m.path("proc"))
	for _, d := range dirs {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(m.path("proc/" + d.Name() + "/stat"))
		if err != nil {
			continue // it ended
		}
		// The name is in brackets and can have anything in it.
		s := string(b)
		i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if i < 0 || j < i {
			continue
		}
		f := strings.Fields(s[j+1:])
		if len(f) < 22 {
			continue
		}
		user, _ := strconv.ParseFloat(f[11], 64)
		system, _ := strconv.ParseFloat(f[12], 64)
		pages, _ := strconv.ParseInt(f[21], 10, 64)
		c.procs[pid] = process{name: s[i+1 : j], ticks: user + system, memory: pages * int64(os.Getpagesize()), linux: pid == 2 || f[1] == "2"}
	}
}

// share says how busy a thread was between two looks, in percent.
func share(a, b [8]float64) (all, programs, system, network, waiting float64, ok bool) {
	var d [8]float64
	total := 0.0
	for i := range d {
		d[i] = max(0, b[i]-a[i])
		total += d[i]
	}
	if total <= 0 {
		return
	}
	for i := range d {
		d[i] *= 100 / total
	}
	programs, system, network, waiting = d[0]+d[1], d[2]+d[7], d[5]+d[6], d[4]
	return programs + system + network, programs, system, network, waiting, true
}

func (m *Monitor) processor(p *api.HardwareProcessor, last, now *counters) {
	p.Load, p.Threads = []float64{}, []api.HardwareThread{}
	if f := strings.Fields(text(m.path("proc/loadavg"))); len(f) >= 3 {
		for _, w := range f[:3] {
			v, _ := strconv.ParseFloat(w, 64)
			p.Load = append(p.Load, v)
		}
	}
	if last != nil {
		if a, prog, sys, net, wait, ok := share(last.threads["cpu"], now.threads["cpu"]); ok {
			p.Percent, p.Programs, p.System, p.Network, p.Waiting = tidy(a), tidy(prog), tidy(sys), tidy(net), tidy(wait)
		}
	}
	sum, known := int64(0), int64(0)
	for i := 0; ; i++ {
		name := "cpu" + strconv.Itoa(i)
		v, ok := now.threads[name]
		if !ok {
			// A thread that is off has no line, but those after it do.
			if i >= len(now.threads)+64 {
				break
			}
			continue
		}
		t := api.HardwareThread{Number: i}
		if last != nil {
			if old, ok := last.threads[name]; ok {
				if a, _, _, net, _, ok := share(old, v); ok {
					t.Percent, t.Network = tidy(a), tidy(net)
				}
			}
		}
		if khz := integer(m.path("sys/devices/system/cpu/" + name + "/cpufreq/scaling_cur_freq")); khz > 0 {
			t.Megahertz = some(int(khz / 1000))
			sum, known = sum+khz/1000, known+1
		}
		p.Threads = append(p.Threads, t)
	}
	if known > 0 {
		p.Megahertz = some(int(sum / known))
	}
	// All threads of a processor tell the same number.
	seen, throttled := map[string]bool{}, int64(0)
	for _, dir := range m.glob("sys/devices/system/cpu/cpu[0-9]*/thermal_throttle") {
		if s := text(filepath.Dir(dir) + "/topology/physical_package_id"); !seen[s] {
			seen[s] = true
			throttled += integer(dir + "/package_throttle_count")
			p.Throttled = &throttled
		}
	}
	b, _ := os.ReadFile(m.path("proc/net/softnet_stat"))
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) >= 2 {
			n, _ := strconv.ParseInt(f[1], 16, 64)
			p.Dropped += n
		}
	}
}

func (m *Monitor) memory() api.HardwareMemory {
	v := map[string]int64{}
	b, _ := os.ReadFile(m.path("proc/meminfo"))
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) >= 2 {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			v[strings.TrimSuffix(f[0], ":")] = n * 1024
		}
	}
	x := api.HardwareMemory{Total: v["MemTotal"], Used: v["MemTotal"] - v["MemAvailable"], Free: v["MemFree"], SwapTotal: v["SwapTotal"], SwapUsed: v["SwapTotal"] - v["SwapFree"]}
	x.Cache = max(0, v["MemAvailable"]-v["MemFree"])
	for i, dir := range m.glob("sys/devices/system/edac/mc/mc[0-9]*") {
		if i == 0 {
			x.Corrected, x.Uncorrected = new(int64), new(int64)
		}
		*x.Corrected += integer(dir + "/ce_count")
		*x.Uncorrected += integer(dir + "/ue_count")
	}
	return x
}

// fileSystems lists each one once, with its shortest path.
func (m *Monitor) fileSystems() []api.HardwareFileSystem {
	out := []api.HardwareFileSystem{}
	b, _ := os.ReadFile(m.path("proc/self/mounts"))
	at := map[string]int{}
	for l := range strings.Lines(string(b)) {
		f := strings.Fields(l)
		if len(f) < 3 || !strings.HasPrefix(f[0], "/dev/") || f[2] == "squashfs" || f[2] == "iso9660" {
			continue
		}
		device, path := strings.TrimPrefix(f[0], "/dev/"), strings.ReplaceAll(f[1], `\040`, " ")
		if i, ok := at[device]; ok {
			if len(path) < len(out[i].Path) {
				out[i].Path = path
			}
			continue
		}
		at[device] = len(out)
		out = append(out, api.HardwareFileSystem{Device: device, Path: path, Type: f[2]})
	}
	for i := range out {
		var s syscall.Statfs_t
		if syscall.Statfs(m.path(out[i].Path), &s) == nil {
			// What is kept for root cannot be used by others, as df counts too.
			out[i].Used = int64(s.Blocks-s.Bfree) * int64(s.Bsize)
			out[i].Size = out[i].Used + int64(s.Bavail)*int64(s.Bsize)
		}
	}
	slices.SortFunc(out, func(a, b api.HardwareFileSystem) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// processes returns those that use the most processor time or memory.
func processes(last, now *counters) []api.HardwareProcess {
	total := 0.0
	if last != nil {
		for i, v := range now.threads["cpu"] {
			total += v - last.threads["cpu"][i]
		}
	}
	known := total > 0 && last != nil && len(last.procs) > 0
	sums := map[string]*api.HardwareProcess{}
	for pid, p := range now.procs {
		name := p.name
		if p.linux {
			name = "Linux"
		}
		x := sums[name]
		if x == nil {
			x = &api.HardwareProcess{Name: name}
			if known {
				x.Percent = new(float64)
			}
			sums[name] = x
		}
		x.Count++
		x.Memory += p.memory
		if known {
			// A new program has no time before.
			if old, ok := last.procs[pid]; ok && old.name == p.name {
				*x.Percent += 100 * max(0, p.ticks-old.ticks) / total
			}
		}
	}
	all := []api.HardwareProcess{}
	for _, x := range sums {
		if x.Percent != nil {
			x.Percent = tidy(*x.Percent)
		}
		all = append(all, *x)
	}
	const most = 12
	keep := map[string]bool{}
	busy := func(p api.HardwareProcess) float64 {
		if p.Percent == nil {
			return 0
		}
		return *p.Percent
	}
	for _, by := range []func(a, b api.HardwareProcess) int{
		func(a, b api.HardwareProcess) int { return cmp.Compare(b.Memory, a.Memory) },
		func(a, b api.HardwareProcess) int { return cmp.Compare(busy(b), busy(a)) },
	} {
		slices.SortFunc(all, func(a, b api.HardwareProcess) int { return cmp.Or(by(a, b), strings.Compare(a.Name, b.Name)) })
		for _, p := range all[:min(most, len(all))] {
			keep[p.Name] = true
		}
	}
	return slices.DeleteFunc(all, func(p api.HardwareProcess) bool { return !keep[p.Name] })
}
