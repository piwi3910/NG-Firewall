package hardware

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

type portCounters struct{ rxBytes, txBytes, rxPackets, txPackets, damaged, missed float64 }

var vendors = map[string]string{"0x8086": "Intel", "0x10ec": "Realtek", "0x14e4": "Broadcom", "0x15b3": "Mellanox", "0x1d6a": "Marvell", "0x1af4": "Red Hat", "0x15ad": "VMware", "0x1425": "Chelsio", "0x8088": "Wangxun", "0x1969": "Qualcomm Atheros", "0x168c": "Qualcomm Atheros", "0x17cb": "Qualcomm", "0x14c3": "MediaTek", "0x0e8d": "MediaTek", "0x0bda": "Realtek", "0x0b95": "ASIX", "0x1ae0": "Google", "0x1d0f": "Amazon"}

// isPort reports whether the interface at dir is a port of a network card. A virtual
// function is none: it belongs to a container, and its traffic does not come here.
func isPort(dir string) bool { return exists(dir+"/device") && !exists(dir+"/device/physfn") }

// ports looks at the network cards. Interfaces that only exist in Linux are left out.
func (m *Monitor) ports(last, now *counters) []api.HardwarePort {
	out := []api.HardwarePort{}
	most, _ := m.largest()
	droppers, _ := m.droppers()
	for _, dir := range m.glob("sys/class/net/*") {
		device := dir + "/device"
		if !isPort(dir) {
			continue
		}
		name := filepath.Base(dir)
		count := func(names ...string) (sum int64) {
			for _, n := range names {
				sum += integer(dir + "/statistics/" + n)
			}
			return sum
		}
		p := api.HardwarePort{
			Name: name, Mac: some(text(dir + "/address")), Up: text(dir+"/carrier") == "1",
			Received: count("rx_packets"), Sent: count("tx_packets"), Damaged: count("rx_errors", "tx_errors"), Missed: count("rx_missed_errors"),
			Dropped: count("rx_dropped", "tx_dropped"), LinkLosses: integer(dir + "/carrier_down_count"),
		}
		if n := integer(dir + "/mtu"); n > 0 {
			p.Mtu = some(int(n))
		}
		if n := most[name]; n > 0 {
			p.MtuMax = some(n)
		}
		if p.Up {
			if n := integer(dir + "/speed"); n > 0 {
				p.Megabits = some(int(n))
			}
			if d := text(dir + "/duplex"); d != "" {
				p.HalfDuplex = some(d == "half")
			}
		}
		if q, _ := filepath.Glob(dir + "/queues/rx-*"); q != nil {
			p.Queues = len(q)
		}
		if l, err := os.Readlink(device + "/driver"); err == nil {
			p.Driver = some(filepath.Base(l))
		}
		if m.root == "" {
			p.Firmware = firmware(name)
			p.FlowControl = flow(name)
		}
		p.Offloads = new(m.offloads(name, p.Queues, droppers))
		if n := mostFunctions(device); n > 0 {
			p.VirtualFunctionsMax = some(n)
		}
		m.describe(&p, dir)
		if s := text(device + "/current_link_width"); s != "" && s != "0" {
			short := func(speed string) string { return strings.TrimSuffix(text(device+"/"+speed), " PCIe") }
			p.Slot = some(short("current_link_speed") + " x" + s)
			if x := text(device + "/max_link_width"); x != "" && x != "255" {
				p.SlotMax = some(short("max_link_speed") + " x" + x)
			}
		}
		c := portCounters{float64(count("rx_bytes")), float64(count("tx_bytes")), float64(p.Received), float64(p.Sent), float64(p.Damaged), float64(p.Missed)}
		now.ports[name] = c
		if last != nil {
			if old, ok := last.ports[name]; ok {
				s := now.at.Sub(last.at).Seconds()
				speed := func(a, b float64) *float64 {
					if s <= 0 || b < a {
						return nil
					}
					return tidy((b - a) / s)
				}
				p.ReceiveBitsPerSecond, p.SendBitsPerSecond = speed(old.rxBytes*8, c.rxBytes*8), speed(old.txBytes*8, c.txBytes*8)
				p.ReceivePacketsPerSecond, p.SendPacketsPerSecond = speed(old.rxPackets, c.rxPackets), speed(old.txPackets, c.txPackets)
			}
		}
		if x := m.modules[name]; x != nil {
			p.Module = &x.HardwarePortModule
		}
		p.Kind = m.kind(&p, dir)
		out = append(out, p)
	}
	return out
}

// describe takes the names from the database of udev, which knows most cards.
func (m *Monitor) describe(p *api.HardwarePort, dir string) {
	b, _ := os.ReadFile(m.path("run/udev/data/n" + text(dir+"/ifindex")))
	for l := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch k {
		case "E:ID_VENDOR_FROM_DATABASE":
			p.Vendor = some(v)
		case "E:ID_MODEL_FROM_DATABASE":
			p.Model = some(v)
		}
	}
	id, model, bus := text(dir+"/device/vendor"), text(dir+"/device/device"), "PCI"
	// A card on USB is one of the functions of a device, which has the numbers.
	if at, err := filepath.EvalSymlinks(dir + "/device"); id == "" && err == nil {
		at = filepath.Dir(at)
		if v := text(at + "/idVendor"); v != "" {
			id, model, bus = "0x"+v, text(at+"/idProduct"), "USB"
		}
	}
	if p.Vendor == nil {
		p.Vendor = some(vendors[id])
	}
	if p.Model == nil && strings.HasPrefix(id, "0x") {
		p.Model = some(bus + " " + strings.TrimPrefix(id, "0x") + ":" + strings.TrimPrefix(model, "0x"))
	}
	p.Card = card(p, id)
}

func firmware(name string) *string {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	i, err := unix.IoctlGetEthtoolDrvinfo(fd, name)
	if err != nil {
		return nil
	}
	if s := strings.TrimSpace(unix.ByteSliceToString(i.Fw_version[:])); !placeholder(s) {
		return &s
	}
	return nil
}

// mostFunctions is how many virtual functions the card at this device can
// make, 0 without SR-IOV. PCI keeps the number in 16 bits.
func mostFunctions(device string) int {
	n, _ := strconv.ParseUint(text(device+"/sriov_totalvfs"), 10, 16)
	return int(n)
}
