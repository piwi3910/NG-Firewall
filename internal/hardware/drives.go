package hardware

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
)

// driveName leaves out partitions, arrays, memory, and the boot parts of an eMMC.
var driveName = regexp.MustCompile(`^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+)$`)

func (m *Monitor) drives(last, now *counters) []api.HardwareDrive {
	out := []api.HardwareDrive{}
	for _, dir := range m.glob("sys/block/*") {
		name := filepath.Base(dir)
		size := integer(dir+"/size") * 512
		if !driveName.MatchString(name) || size == 0 {
			continue
		}
		d := api.HardwareDrive{Name: name, Size: size, Health: api.HardwareDriveHealthUnknown, Reasons: []string{}, Kind: api.HardwareDriveKindSsd}
		switch {
		case strings.HasPrefix(name, "nvme"):
			d.Kind = api.HardwareDriveKindNvme
		case strings.HasPrefix(name, "mmcblk"):
			d.Kind = api.HardwareDriveKindFlash
			m.flash(&d, dir)
		case text(dir+"/queue/rotational") == "1":
			d.Kind = api.HardwareDriveKindHdd
		}
		if d.Model == nil {
			d.Model = some(text(dir + "/device/model"))
		}
		d.Serial, d.Firmware = some(text(dir+"/device/serial")), some(text(dir+"/device/firmware_rev"))
		file := m.path(HealthDir + "/" + name + ".json")
		if b, err := os.ReadFile(file); err == nil {
			if parseHealth(b, &d) {
				if i, err := os.Stat(file); err == nil {
					t := i.ModTime()
					d.Checked = &t
				}
			}
		}
		if last != nil {
			a, known := last.disks[name]
			b := now.disks[name]
			if ms := float64(now.at.Sub(last.at).Milliseconds()); known && ms > 0 && b[0] >= a[0] && b[1] >= a[1] {
				d.ReadBytesPerSecond, d.WriteBytesPerSecond = tidy((b[0]-a[0])*1000/ms), tidy((b[1]-a[1])*1000/ms)
				d.BusyPercent = tidy(min(100, max(0, b[2]-a[2])*100/ms))
			}
		}
		out = append(out, d)
	}
	return out
}

// flash reads what an eMMC tells Linux. SD cards tell nothing about wear.
func (m *Monitor) flash(d *api.HardwareDrive, dir string) {
	d.Model = some(text(dir + "/device/name"))
	life := strings.Fields(text(dir + "/device/life_time"))
	worst := int64(0)
	for _, w := range life {
		n, _ := strconv.ParseInt(w, 0, 64)
		worst = max(worst, n)
	}
	if worst == 0 {
		return
	}
	// 1 is up to 10 percent, 11 is more than 100.
	d.WearPercent = some(int(worst * 10))
	end, _ := strconv.ParseInt(text(dir+"/device/pre_eol_info"), 0, 64)
	judge(d, end >= 3, worst*10, 0)
	now := time.Now()
	d.Checked = &now
}

type attribute struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Value int64  `json:"value"`
	Raw   struct {
		Value int64 `json:"value"`
	} `json:"raw"`
}

// parseHealth reads the answer of smartctl. It returns false if the drive told
// nothing.
func parseHealth(b []byte, d *api.HardwareDrive) bool {
	var x struct {
		Model    string `json:"model_name"`
		Serial   string `json:"serial_number"`
		Firmware string `json:"firmware_version"`
		Status   *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		Temperature *struct {
			Current float64 `json:"current"`
		} `json:"temperature"`
		Time *struct {
			Hours int64 `json:"hours"`
		} `json:"power_on_time"`
		Starts *int64 `json:"power_cycle_count"`
		Used   *struct {
			Percent int `json:"current_percent"`
		} `json:"endurance_used"`
		Nvme *struct {
			Warning   int   `json:"critical_warning"`
			Spare     int   `json:"available_spare"`
			Threshold int   `json:"available_spare_threshold"`
			Used      int   `json:"percentage_used"`
			Written   int64 `json:"data_units_written"`
			Errors    int64 `json:"media_errors"`
		} `json:"nvme_smart_health_information_log"`
		Ata struct {
			Table []attribute `json:"table"`
		} `json:"ata_smart_attributes"`
	}
	if json.Unmarshal(b, &x) != nil || x.Status == nil && x.Nvme == nil && len(x.Ata.Table) == 0 {
		return false
	}
	set := func(to **string, v string) {
		if v != "" {
			*to = &v
		}
	}
	set(&d.Model, x.Model)
	set(&d.Serial, x.Serial)
	set(&d.Firmware, x.Firmware)
	d.Starts = x.Starts
	if x.Temperature != nil && x.Temperature.Current > 0 {
		d.Celsius = &x.Temperature.Current
	}
	if x.Time != nil {
		d.Hours = &x.Time.Hours
	}
	failing, waiting := x.Status != nil && !x.Status.Passed, int64(0)
	if n := x.Nvme; n != nil {
		written := n.Written * 512_000
		d.WearPercent, d.SparePercent, d.WrittenBytes, d.Errors = &n.Used, &n.Spare, &written, &n.Errors
		// Heat, which is bit 1, passes and is watched as a temperature.
		const lasting = 1 | 4 | 8 | 16
		// smartctl fails a drive for each of the bits.
		failing = n.Warning&lasting != 0 || failing && n.Warning == 0
		if n.Warning&1 != 0 || n.Threshold > 0 && n.Spare < n.Threshold {
			d.Reasons = append(d.Reasons, "Its spare space is nearly used up")
		}
		if n.Warning&8 != 0 {
			d.Reasons = append(d.Reasons, "It can only be read any more")
		}
	}
	if len(x.Ata.Table) > 0 {
		replaced := int64(0)
		for _, a := range x.Ata.Table {
			switch a.ID {
			case 5:
				replaced += a.Raw.Value & 0xffffffff
			case 197, 198:
				// Both count the same places on most drives.
				waiting = max(waiting, a.Raw.Value&0xffffffff)
			case 177, 202, 231, 233:
				// The value begins at 100 and falls. Several makers use one of these.
				known := strings.Contains(a.Name, "Wear") || strings.Contains(a.Name, "Life")
				if known && d.WearPercent == nil && a.Value > 0 && a.Value <= 100 {
					used := int(100 - a.Value)
					d.WearPercent = &used
				}
			case 241:
				unit := map[string]int64{"Total_LBAs_Written": 512, "Host_Writes_32MiB": 32 << 20, "Host_Writes_GiB": 1 << 30, "Lifetime_Writes_GiB": 1 << 30, "Total_Writes_GiB": 1 << 30}[a.Name]
				if unit > 0 {
					d.WrittenBytes = some(a.Raw.Value * unit)
				}
			}
		}
		sum := replaced + waiting
		d.Errors = &sum
	}
	if x.Used != nil {
		d.WearPercent = &x.Used.Percent
	}
	wear := int64(0)
	if d.WearPercent != nil {
		wear = int64(*d.WearPercent)
	}
	judge(d, failing, wear, waiting)
	return true
}

// judge sums up the health of a drive.
func judge(d *api.HardwareDrive, failing bool, wear, unreadable int64) {
	d.Health = api.HardwareDriveHealthGood
	if wear >= 90 {
		d.Reasons = append(d.Reasons, fmt.Sprintf("%d%% of its planned life is used", wear))
	}
	if unreadable > 0 {
		d.Reasons = append(d.Reasons, fmt.Sprintf("Places that cannot be read: %d", unreadable))
	}
	if d.Kind == api.HardwareDriveKindNvme && d.Errors != nil && *d.Errors > 0 {
		d.Reasons = append(d.Reasons, fmt.Sprintf("Data that could not be read or written: %d times", *d.Errors))
	}
	if failing && len(d.Reasons) == 0 {
		d.Reasons = append(d.Reasons, "The drive expects to fail soon")
	}
	if failing {
		d.Health = api.HardwareDriveHealthFailing
	} else if len(d.Reasons) > 0 {
		d.Health = api.HardwareDriveHealthWarning
	}
}
