package hardware

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// machine is a tree of files like those of Linux.
type machine struct {
	t    *testing.T
	root string
}

func (m machine) put(files map[string]string) {
	m.t.Helper()
	for name, s := range files {
		p := filepath.Join(m.root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			m.t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			m.t.Fatal(err)
		}
	}
}

func (m machine) link(at, to string) {
	m.t.Helper()
	p := filepath.Join(m.root, at)
	if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.MkdirAll(filepath.Join(m.root, to), 0o755), os.Symlink(filepath.Join(m.root, to), p)); err != nil {
		m.t.Fatal(err)
	}
}

func example(t *testing.T) (machine, *Monitor, *[]string) {
	x := machine{t, t.TempDir()}
	x.put(map[string]string{
		"proc/stat":              "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0 0 0\ncpu1 50 0 50 400 0 0 0 0 0 0\n",
		"proc/loadavg":           "0.50 0.25 0.10 1/100 99\n",
		"proc/meminfo":           "MemTotal: 1000 kB\nMemFree: 200 kB\nMemAvailable: 600 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
		"proc/cpuinfo":           "processor: 0\nmodel name\t: Example CPU\nflags\t\t: fpu vme\n",
		"proc/diskstats":         " 259 0 nvme0n1 1 0 1000 0 1 0 2000 0 0 100 0\n",
		"proc/net/softnet_stat":  "00000010 00000002 0\n00000010 0000000a 0\n",
		"proc/2/stat":            "2 (kthreadd) S 0 0 0 0 -1 0 0 0 0 0 5 5 0 0 20 0 1 0 1 0 0 0\n",
		"proc/77/stat":           "77 (a (b) c) S 1 0 0 0 -1 0 0 0 0 0 10 10 0 0 20 0 1 0 1 0 25 0\n",
		"sys/block/nvme0n1/size": "2000000\n", "sys/block/md0/size": "2000\n",
		"sys/block/nvme0n1/device/model":         "Example SSD   \n",
		"sys/class/net/lo/address":               "00:00:00:00:00:00\n",
		"sys/class/net/eth0/carrier":             "1\n",
		"sys/class/net/eth0/speed":               "2500\n",
		"sys/class/net/eth0/duplex":              "full\n",
		"sys/class/net/eth0/ifindex":             "3\n",
		"sys/devices/pci/eth/vendor":             "0x8086\n",
		"sys/devices/pci/eth/current_link_speed": "5.0 GT/s PCIe\n", "sys/devices/pci/eth/current_link_width": "1\n",
		"run/udev/data/n3":                    "E:ID_MODEL_FROM_DATABASE=Ethernet Controller I226-V\n",
		"sys/class/dmi/id/sys_vendor":         "Example Ltd\n",
		"sys/class/dmi/id/product_serial":     "To be filled by O.E.M.\n",
		"sys/devices/cpu/hwmon/name":          "k10temp\n",
		"sys/devices/cpu/hwmon/temp1_input":   "61250\n",
		"sys/devices/cpu/hwmon/temp1_label":   "Tctl\n",
		"sys/devices/nvme/hwmon/name":         "nvme\n",
		"sys/devices/nvme/hwmon/temp1_input":  "44850\n",
		"sys/devices/nvme/hwmon/temp1_max":    "81850\n",
		"sys/devices/nvme/hwmon/temp1_label":  "Composite\n",
		"sys/devices/board/hwmon/name":        "nct6798\n",
		"sys/devices/board/hwmon/temp1_input": "38000\n",
		"sys/devices/board/hwmon/temp1_max":   "0\n",
		"sys/devices/board/hwmon/temp2_input": "-62000\n",
		"sys/devices/board/hwmon/fan1_input":  "0\n",
		"sys/devices/board/hwmon/fan2_input":  "1200\n",
		"sys/devices/board/hwmon/in0_input":   "1000\n",
	})
	x.link("sys/class/net/eth0/device", "sys/devices/pci/eth")
	x.link("sys/class/hwmon/hwmon0", "sys/devices/cpu/hwmon")
	x.link("sys/class/hwmon/hwmon1", "sys/devices/nvme/hwmon")
	x.link("sys/devices/nvme/hwmon/device", "sys/devices/nvme/nvme0")
	x.link("sys/devices/nvme/nvme0/nvme0n1", "sys/devices/nvme/n")
	x.link("sys/class/hwmon/hwmon2", "sys/devices/board/hwmon")
	x.statistics(1000, 0, 0)
	m := New(false)
	var told []string
	m.root, m.publish = x.root, func(kind, name, _ string) { told = append(told, kind+" "+name) }
	m.module = func(string) (*module, error) { return nil, errors.New("none") }
	return x, m, &told
}

func (m machine) statistics(packets, damaged, missed int) {
	d := "sys/class/net/eth0/statistics/"
	m.put(map[string]string{d + "rx_packets": strconv.Itoa(packets), d + "tx_packets": "0", d + "rx_bytes": strconv.Itoa(packets * 1000), d + "tx_bytes": "0", d + "rx_errors": strconv.Itoa(damaged), d + "rx_missed_errors": strconv.Itoa(missed)})
}

func TestLook(t *testing.T) {
	x, m, told := example(t)
	start := time.Unix(1_800_000_000, 0)
	m.asked = start
	m.look(start)
	x.put(map[string]string{
		"proc/stat":      "cpu  120 0 110 850 0 0 20 0 0 0\ncpu0 70 0 60 400 0 0 20 0 0 0\ncpu1 50 0 50 450 0 0 0 0 0 0\n",
		"proc/diskstats": " 259 0 nvme0n1 1 0 3000 0 1 0 2000 0 0 5100 0\n",
		"proc/77/stat":   "77 (a (b) c) S 1 0 0 0 -1 0 0 0 0 0 20 20 0 0 20 0 1 0 1 0 25 0\n",
	})
	x.statistics(2000, 0, 0)
	m.look(start.Add(10 * time.Second))
	h := m.now
	p := h.Processor
	if *p.Percent != 50 || *p.Programs != 20 || *p.System != 10 || *p.Network != 20 || p.Dropped != 12 || len(p.Threads) != 2 || *p.Threads[0].Percent != 100 || *p.Threads[1].Percent != 0 || *p.Model != "Example CPU" {
		t.Errorf("processor %+v", p)
	}
	if h.Memory.Total != 1_024_000 || h.Memory.Used != 400*1024 || h.Memory.Cache != 400*1024 || h.Memory.Corrected != nil {
		t.Errorf("memory %+v", h.Memory)
	}
	if len(h.Drives) != 1 || *h.Drives[0].Model != "Example SSD" || *h.Drives[0].ReadBytesPerSecond != 102_400 || *h.Drives[0].BusyPercent != 50 || *h.Drives[0].Celsius != 44.85 || h.Drives[0].Health != api.HardwareDriveHealthUnknown {
		t.Errorf("drives %+v", h.Drives)
	}
	if len(h.Ports) != 1 {
		t.Fatalf("ports %+v", h.Ports)
	}
	if e := h.Ports[0]; *e.Megabits != 2500 || *e.Model != "Ethernet Controller I226-V" || *e.Vendor != "Intel" || *e.Slot != "5.0 GT/s x1" || *e.ReceivePacketsPerSecond != 100 || *e.ReceiveBitsPerSecond != 800_000 {
		t.Errorf("port %+v", e)
	}
	var names []string
	for _, s := range h.Temperatures {
		names = append(names, s.Name)
	}
	if s := strings.Join(names, "; "); s != "Processor, Tctl; Drive nvme0n1; Mainboard, 1" {
		t.Error(s)
	}
	if *h.Temperatures[0].Limit != hotProcessor || *h.Temperatures[1].Limit != 81.85 || h.Temperatures[2].Limit != nil {
		t.Errorf("limits %+v", h.Temperatures)
	}
	if len(h.Fans) != 1 || h.Fans[0].Name != "Fan 2" || len(h.Readings) != 0 {
		t.Errorf("fans %+v %+v", h.Fans, h.Readings)
	}
	if h.Machine.Serial != nil || *h.Machine.Vendor != "Example Ltd" || h.Machine.Virtual {
		t.Errorf("machine %+v", h.Machine)
	}
	if len(h.Processes) != 2 || h.Processes[0].Name != "a (b) c" || *h.Processes[0].Percent != 20 {
		t.Errorf("programs %+v", h.Processes)
	}
	v := m.Values()
	if v[Series(api.HardwareSeriesKindTemperature, "Drive nvme0n1")] != 44.85 || v[Series(api.HardwareSeriesKindPackets, "eth0")] != 100 || v[Series(api.HardwareSeriesKindMemory, "used")] != 40 {
		t.Errorf("values %v", v)
	}
	if k, n, ok := Parse(Series(api.HardwareSeriesKindFan, "Fan 2")); !ok || k != api.HardwareSeriesKindFan || n != "Fan 2" {
		t.Error("a name does not survive")
	}
	if len(h.Problems)+len(*told) != 0 {
		t.Errorf("problems %+v", h.Problems)
	}
}

func TestProblems(t *testing.T) {
	x, m, told := example(t)
	now := time.Unix(1_800_000_000, 0)
	next := func(n int) {
		for range n {
			m.look(now)
			now = now.Add(10 * time.Second)
		}
	}
	next(1)
	// A short peak is nothing.
	x.put(map[string]string{"sys/devices/cpu/hwmon/temp1_input": "99000\n"})
	next(2)
	x.put(map[string]string{"sys/devices/cpu/hwmon/temp1_input": "70000\n"})
	next(5)
	if len(*told) != 0 {
		t.Fatal(*told)
	}
	x.put(map[string]string{"sys/devices/cpu/hwmon/temp1_input": "99000\n", "sys/devices/board/hwmon/fan2_input": "0\n"})
	x.statistics(1_000_000, 500, 0)
	next(5)
	if len(m.now.Problems) != 3 || !m.now.Problems[0].Severe || m.now.Problems[2].Severe {
		t.Errorf("problems %+v", m.now.Problems)
	}
	// Just below the limit it is still a problem.
	x.put(map[string]string{"sys/devices/cpu/hwmon/temp1_input": "93000\n", "sys/devices/board/hwmon/fan2_input": "900\n"})
	next(5)
	if len(m.now.Problems) != 2 {
		t.Errorf("problems %+v", m.now.Problems)
	}
	x.put(map[string]string{"sys/devices/cpu/hwmon/temp1_input": "60000\n"})
	next(100) // the packets count for some minutes
	if len(m.now.Problems) != 0 {
		t.Errorf("problems %+v", m.now.Problems)
	}
	n := map[string]int{}
	for _, s := range *told {
		n[s]++
	}
	for _, s := range []string{"hardware-temperature Processor, Tctl", "hardware-fan Fan 2", "hardware-port eth0", "hardware-over Processor, Tctl", "hardware-over Fan 2", "hardware-over eth0"} {
		if n[s] != 1 {
			t.Errorf("%d times %q in %q", n[s], s, *told)
		}
	}
}

func TestHealth(t *testing.T) {
	read := func(s string) (d api.HardwareDrive, ok bool) {
		d.Kind = api.HardwareDriveKindSsd
		if strings.Contains(s, "nvme") {
			d.Kind = api.HardwareDriveKindNvme
		}
		ok = parseHealth([]byte(s), &d)
		return d, ok
	}
	d, ok := read(`{"model_name":"X","smart_status":{"passed":true},"temperature":{"current":41},"power_on_time":{"hours":5000},"nvme_smart_health_information_log":{"critical_warning":0,"available_spare":100,"available_spare_threshold":10,"percentage_used":7,"data_units_written":2000,"media_errors":0}}`)
	if !ok || d.Health != api.HardwareDriveHealthGood || *d.WearPercent != 7 || *d.WrittenBytes != 1_024_000_000 || *d.Hours != 5000 || *d.Celsius != 41 {
		t.Errorf("%+v", d)
	}
	// Heat alone passes.
	d, _ = read(`{"smart_status":{"passed":false},"nvme_smart_health_information_log":{"critical_warning":2,"available_spare":100,"available_spare_threshold":10,"percentage_used":7}}`)
	if d.Health != api.HardwareDriveHealthGood {
		t.Errorf("%+v", d)
	}
	d, _ = read(`{"smart_status":{"passed":false},"nvme_smart_health_information_log":{"critical_warning":1,"available_spare":3,"available_spare_threshold":10,"percentage_used":120}}`)
	if d.Health != api.HardwareDriveHealthFailing || len(d.Reasons) != 2 {
		t.Errorf("%+v", d)
	}
	d, _ = read(`{"smart_status":{"passed":true},"ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":100,"raw":{"value":3}},{"id":197,"name":"Current_Pending_Sector","value":100,"raw":{"value":8}},{"id":198,"name":"Offline_Uncorrectable","value":100,"raw":{"value":8}},{"id":177,"name":"Wear_Leveling_Count","value":88,"raw":{"value":150}},{"id":241,"name":"Total_LBAs_Written","value":99,"raw":{"value":1000}}]}}`)
	if d.Health != api.HardwareDriveHealthWarning || *d.Errors != 11 || *d.WearPercent != 12 || *d.WrittenBytes != 512_000 {
		t.Errorf("%+v", d)
	}
	d, _ = read(`{"smart_status":{"passed":false}}`)
	if d.Health != api.HardwareDriveHealthFailing || len(d.Reasons) != 1 {
		t.Errorf("%+v", d)
	}
	if _, ok := read(`{"smartctl":{"exit_status":2}}`); ok {
		t.Error("no answer counts as one")
	}
}

func TestModule(t *testing.T) {
	b := make([]byte, 512)
	b[0], b[92] = 3, 0x68
	copy(b[20:], "Example         ")
	put := func(at int, v uint16) { binary.BigEndian.PutUint16(b[at:], v) }
	put(256, 75<<8)
	put(256+96, 42<<8+128)
	put(256+98, 33000)
	put(256+102, 5000)
	put(256+104, 10000)
	x := parseModule(b)
	if *x.Vendor != "Example" || *x.Celsius != 42.5 || *x.Volts != 3.3 || *x.SendDbm != -3.01 || *x.ReceiveDbm != 0 || x.hot != 75 {
		t.Errorf("%+v", x)
	}
	b[92] = 0
	if x := parseModule(b); x.Celsius != nil {
		t.Error("a module without measurements has some")
	}
	if parseModule(b[:100]) != nil || parseModule(make([]byte, 256)) != nil {
		t.Error("nonsense counts as a module")
	}
}

func TestMemoryModules(t *testing.T) {
	s := make([]byte, 0x28)
	s[0], s[1] = 17, 0x28
	binary.LittleEndian.PutUint16(s[0x0c:], 0x7fff)
	binary.LittleEndian.PutUint32(s[0x1c:], 32768)
	s[0x10], s[0x12], s[0x17], s[0x1a] = 1, 0x22, 2, 3
	binary.LittleEndian.PutUint16(s[0x15:], 5600)
	empty := make([]byte, 0x28)
	empty[0], empty[1] = 17, 0x28
	b := append(append([]byte{0, 4, 0, 0, 0, 0}, s...), "DIMM 0\x00Example\x00PART-1\x00\x00"...)
	b = append(append(b, empty...), 0, 0)
	b = append(b, 127, 4, 0, 0, 0, 0)
	l := memoryModules(b)
	if len(l) != 1 || l[0].Slot != "DIMM 0" || l[0].Size != 32<<30 || *l[0].Type != "DDR5" || *l[0].Megatransfers != 5600 || *l[0].Vendor != "Example" || *l[0].Part != "PART-1" {
		t.Errorf("%+v", l)
	}
	for i := range b {
		memoryModules(b[:i]) // a table that is cut off
	}
}

// A Minisforum MS-A2: its drive comes before the processor, and no driver reads its fans.
func TestNoFans(t *testing.T) {
	x := machine{t, t.TempDir()}
	x.put(map[string]string{
		"proc/diskstats":                " 259 0 nvme0n1 1 0 1000 0 1 0 2000 0 0 100 0\n",
		"sys/block/nvme0n1/size":        "2000000\n",
		"sys/class/dmi/id/product_name": "MS-A2\n",
		"sys/devices/nvme/hwmon/name":   "nvme\n", "sys/devices/nvme/hwmon/temp1_input": "38000\n", "sys/devices/nvme/hwmon/temp1_label": "Composite\n",
		"sys/devices/cpu/hwmon/name": "k10temp\n", "sys/devices/cpu/hwmon/temp1_input": "59000\n",
		"run/kvguard-sensors/it87": "No such device\n", "run/kvguard-sensors/nct6775": "",
	})
	x.link("sys/devices/nvme/hwmon/device", "sys/devices/nvme/nvme0")
	x.link("sys/devices/nvme/nvme0/nvme0n1", "sys/devices/nvme/n")
	x.link("sys/class/hwmon/hwmon0", "sys/devices/nvme/hwmon")
	x.link("sys/class/hwmon/hwmon1", "sys/devices/cpu/hwmon")
	x.put(map[string]string{"sys/devices/wifi/hwmon/name": "mt7921_phy0\n", "sys/devices/wifi/hwmon/temp1_input": "46000\n"})
	x.link("sys/devices/wifi/hwmon/device", "sys/devices/wifi/ieee80211/phy0")
	x.link("sys/class/hwmon/hwmon2", "sys/devices/wifi/hwmon")
	m := New(false)
	m.root = x.root + "/"
	look := func() api.Hardware { m.look(time.Unix(1_800_000_000, 0)); return m.now }
	h := look()
	if len(h.Drives) != 1 || h.Drives[0].Celsius == nil || *h.Drives[0].Celsius != 38 {
		t.Errorf("drives %+v %+v", h.Drives, h.Temperatures)
	}
	if h.NoFans == nil || !strings.Contains(*h.NoFans, "IT5571") || strings.Join(h.SensorChips, " ") != "k10temp mt7921_phy0 nvme" {
		t.Errorf("%v %v", h.NoFans, h.SensorChips)
	}
	if !slices.ContainsFunc(h.Temperatures, func(t api.HardwareTemperature) bool { return t.Name == "Wi-Fi card" && t.Celsius == 46 }) {
		t.Errorf("temperatures %+v", h.Temperatures)
	}
	if d := h.SensorDrivers; len(d) != 2 || d[0].Loaded || *d[0].Error != "No such device" || !d[1].Loaded {
		t.Errorf("drivers %+v", d)
	}
	x.put(map[string]string{"sys/devices/cpu/hwmon/fan1_input": "0\n"})
	if h := look(); !strings.HasPrefix(*h.NoFans, "None of the 1") {
		t.Error(*h.NoFans)
	}
	x.put(map[string]string{"sys/devices/cpu/hwmon/fan1_input": "900\n"})
	if h := look(); h.NoFans != nil || len(h.Fans) != 1 {
		t.Error("there is a fan")
	}
}

func TestPortKind(t *testing.T) {
	const other, none = 0xff, 0xef
	for name, c := range map[string]struct {
		model  string
		file   string
		module bool
		socket *socket
		want   api.PortKind
	}{
		"copper card":                  {model: "Ethernet Controller I226-V", socket: &socket{port: 0, copper: true}, want: api.PortKindCopper},
		"chip on a board":              {socket: &socket{port: 2, copper: true}, want: api.PortKindCopper},
		"empty X710":                   {model: "Ethernet Controller X710 for 10GbE SFP+", socket: &socket{port: other}, want: api.PortKindSfp},
		"X710 with a copper module":    {model: "Ethernet Controller X710 for 10GbE SFP+", socket: &socket{port: 0, copper: true}, want: api.PortKindSfp},
		"X710 for copper, no link":     {model: "Ethernet Controller X710 for 10GBASE-T", socket: &socket{port: other}, want: api.PortKindCopper},
		"card for both, this is fiber": {model: "Adapter with 2x SFP+ and 2x 1000BASE-T", socket: &socket{port: 3, fiber: true}, want: api.PortKindSfp},
		"unknown card with a module":   {module: true, socket: &socket{port: 0, copper: true}, want: api.PortKindSfp},
		"unknown card, empty":          {socket: &socket{port: none, fiber: true}, want: api.PortKindSfp},
		"cable with fixed ends":        {socket: &socket{port: 5}, want: api.PortKindSfp},
		"virtual":                      {socket: &socket{port: other}},
		"no answer":                    {},
		"wifi":                         {file: "phy80211/name", want: api.PortKindWifi},
		"modem":                        {file: "uevent", want: api.PortKindMobile},
	} {
		t.Run(name, func(t *testing.T) {
			x := machine{t, t.TempDir()}
			dir := "sys/class/net/x0/"
			x.put(map[string]string{dir + "address": "02:00:00:00:00:01\n"})
			if c.file != "" {
				x.put(map[string]string{dir + c.file: "DEVTYPE=wwan\n"})
			}
			m := New(false)
			m.root = x.root
			m.socket = func(string) (socket, error) {
				if c.socket == nil {
					return socket{}, errors.New("none")
				}
				return *c.socket, nil
			}
			p := api.HardwarePort{Name: "x0", Model: some(c.model)}
			if c.module {
				p.Module = &api.HardwarePortModule{}
			}
			got := m.kind(&p, x.root+"/"+dir)
			if c.want == "" && got != nil || c.want != "" && (got == nil || *got != c.want) {
				t.Errorf("got %v, want %q", got, c.want)
			}
		})
	}
}

// The kernel answers the question in two steps, which a wrong layout would break.
func TestReadSocket(t *testing.T) {
	if _, err := readSocket("lo"); err != nil && !errors.Is(err, unix.EOPNOTSUPP) {
		t.Error(err)
	}
	for _, dir := range New(false).glob("sys/class/net/*/device") {
		name := filepath.Base(filepath.Dir(dir))
		s, err := readSocket(name)
		t.Logf("%s: %+v %v", name, s, err)
	}
}

func TestCard(t *testing.T) {
	for _, c := range [][4]string{ // id of the maker, maker and model in the database, in a few words
		{"0x8086", "Intel Corporation", "Ethernet Controller I226-V", "Intel I226-V"},
		{"0x8086", "Intel Corporation", "Ethernet Controller X710 for 10GbE SFP+", "Intel X710 10GbE SFP+"},
		{"0x8086", "Intel Corporation", "Ethernet Connection (7) I219-V", "Intel I219-V"},
		{"0x8086", "Intel Corporation", "82599ES 10-Gigabit SFI/SFP+ Network Connection", "Intel 82599ES 10-Gigabit SFI/SFP+"},
		{"0x8086", "Intel Corporation", "Wi-Fi 6E(802.11ax) AX210/AX1675* 2x2 [Typhoon Peak]", "Intel Wi-Fi 6E AX210/AX1675* 2x2"},
		{"0x10ec", "Realtek Semiconductor Co., Ltd.", "RTL8125 2.5GbE Controller", "Realtek RTL8125 2.5GbE"},
		{"0x10ec", "Realtek Semiconductor Co., Ltd.", "RTL8111/8168/8211/8411 PCI Express Gigabit Ethernet Controller", "Realtek RTL8111/8168/8211/8411"},
		{"0x14c3", "MEDIATEK Corp.", "MT7922 802.11ax PCI Express Wireless Network Adapter", "MediaTek MT7922 802.11ax"},
		{"0x15b3", "Mellanox Technologies", "MT27710 Family [ConnectX-4 Lx]", "Mellanox ConnectX-4 Lx"},
		{"0x1af4", "Red Hat, Inc.", "Virtio network device", "Red Hat Virtio"},
		{"0x15ad", "VMware", "VMXNET3 Ethernet Controller", "VMware VMXNET3"},
		{"0x1234", "Example Technologies, Inc.", "Gigabit Ethernet Controller", "Example Gigabit Ethernet Controller"},
		{"0x1234", "", "PCI 1234:5678", "PCI 1234:5678"},
		{"0x8086", "Intel Corporation", "PCI 8086:ffff", "Intel PCI 8086:ffff"},
		{"", "", "", ""},
	} {
		got := card(&api.HardwarePort{Vendor: some(c[1]), Model: some(c[2])}, c[0])
		if c[3] == "" && got != nil || c[3] != "" && (got == nil || *got != c[3]) {
			t.Errorf("%s %s: got %v, want %q", c[1], c[2], got, c[3])
			if got != nil {
				t.Log(*got)
			}
		}
	}
	// A card on USB that the database does not know.
	x := machine{t, t.TempDir()}
	x.put(map[string]string{"sys/devices/usb/2-1/idVendor": "0bda\n", "sys/devices/usb/2-1/idProduct": "8156\n", "sys/devices/usb/2-1/2-1:1.0/bInterfaceNumber": "00\n", "sys/class/net/x0/address": "\n"})
	x.link("sys/class/net/x0/device", "sys/devices/usb/2-1/2-1:1.0")
	m := New(false)
	m.root = x.root
	p := api.HardwarePort{Name: "x0"}
	m.describe(&p, x.root+"/sys/class/net/x0")
	if p.Card == nil || *p.Card != "Realtek USB 0bda:8156" {
		t.Errorf("%+v", p)
	}
}
