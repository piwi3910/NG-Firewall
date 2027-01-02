package hardware

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// KfdFile is where programs compute on graphics processors of AMD. All of them share it.
const KfdFile = "/dev/kfd"

const amd, intel, nvidia = "1002", "8086", "10de"

// gpus lists the graphics processors. Without their driver they have no files. The simple
// ones of servers and virtual machines cannot compute, so they are not among them.
func (m *Monitor) gpus() []HostDevice {
	var out []HostDevice
	for _, dir := range m.glob("sys/bus/pci/devices/*") {
		vendor := strings.TrimPrefix(text(dir+"/vendor"), "0x")
		if !strings.HasPrefix(text(dir+"/class"), "0x03") || !slices.Contains([]string{amd, intel, nvidia}, vendor) {
			continue
		}
		at := filepath.Base(dir)
		id := vendor + ":" + strings.TrimPrefix(text(dir+"/device"), "0x")
		d := HostDevice{Kind: api.HostDeviceStatusKindGpu, Model: id, Port: at, Stamp: at, Title: m.known("+pci:"+at, "", "", "GPU "+id)}
		// Only what computes. The other file of a card controls the screens.
		for _, r := range m.glob("sys/bus/pci/devices/" + at + "/drm/renderD*") {
			d.Files = m.numbered(d.Files, r, "/dev/dri/"+filepath.Base(r))
		}
		if vendor == amd && len(d.Files) > 0 {
			d.Files = m.numbered(d.Files, m.path("sys/class/kfd/kfd"), KfdFile)
		}
		if vendor == nvidia {
			d.Held = "Debian has no signed driver for GPUs of NVIDIA"
		}
		out = append(out, d)
	}
	return out
}

func (m *Monitor) numbered(l []DeviceFile, dir, file string) []DeviceFile {
	f := DeviceFile{Path: file}
	if _, err := fmt.Sscanf(text(dir+"/dev"), "%d:%d", &f.Major, &f.Minor); err != nil {
		return l
	}
	return append(l, f)
}

// driverless says why a graphics processor has no driver.
func (m *Monitor) driverless(d HostDevice, used bool) string {
	switch {
	case !used:
		return "Its driver starts when a container uses it"
	case strings.HasPrefix(d.Model, amd) && slices.Contains(strings.Fields(text(m.path("proc/cmdline"))), "nomodeset"):
		return "Restart the firewall once, so that its driver can start"
	default:
		return "Its driver is not running. The log of the firewall says why"
	}
}
