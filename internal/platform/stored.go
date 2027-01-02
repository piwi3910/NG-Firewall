package platform

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

// hostUsersLabel marks the pods that run with the users of the firewall, so that no other
// one can.
const hostUsersLabel = "kvguard.local/host-users"

// stored has the disks on storage profiles, by their number.
type stored map[string]storage.DiskState

// waiting says which disk is not there yet, or nothing when all are.
func (s stored) waiting(l []model.StoredDisk) string {
	for _, d := range l {
		if x := s[d.ID]; !x.Ready {
			text := fmt.Sprintf("Waiting for the disk %s on the storage profile %s", d.Path, d.Profile)
			if x.Message != "" {
				text += ": " + x.Message
			}
			return text
		}
	}
	return ""
}

// readStored asks how the disks are. What is mounted stays so while the service starts
// again, so without an answer nothing changes.
func (m *Manager) readStored(ctx context.Context, c model.Config) {
	if m.Stored == nil || len(model.StoredDisks(c)) == 0 {
		m.stored = nil
		return
	}
	l, err := m.Stored(ctx)
	if err != nil {
		slog.Debug("no state of the storage profiles", "error", err)
		return
	}
	out := stored{}
	for _, p := range l {
		for _, d := range p.Disks {
			if d.Message == "" {
				d.Message = p.Message
			}
			if old, ok := m.stored[d.ID]; ok && p.State == api.ModuleStateStarting && old.Ready {
				d = old // it starts again, and does not know yet what it has
			}
			out[d.ID] = d
		}
		if p.State == api.ModuleStateStarting && len(p.Disks) == 0 {
			for id, d := range m.stored {
				if _, ok := out[id]; !ok {
					out[id] = d
				}
			}
		}
	}
	m.stored = out
}

// networkDisk is a disk of a container with its directory on the firewall.
type networkDisk struct {
	model.StoredDisk
	dir string
}

func diskDir(c model.Config, d model.StoredDisk) string {
	p, _ := model.StorageProfile(c, d.Profile)
	return storage.DiskDir(model.StorageID(p), d.ID)
}

func networkDisks(c model.Config, x api.Container) []networkDisk {
	var out []networkDisk
	for _, d := range model.DisksOf(x) {
		out = append(out, networkDisk{d, diskDir(c, d)})
	}
	return out
}

func machineDisks(x api.VirtualMachine) []model.StoredDisk {
	var out []model.StoredDisk
	for _, d := range model.List(x.Disks) {
		if s, ok := model.MachineDisk(x, d); ok {
			out = append(out, s)
		}
	}
	return out
}

// needed are the rights that programs of ordinary images need to start as root and go on
// as somebody else.
var needed = []string{"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "SETUID", "SETGID", "KILL", "NET_BIND_SERVICE"}

// restrict takes away what root in a container without users of its own could use against
// the firewall.
func restrict(container object) {
	s := container["securityContext"].(object)
	s["allowPrivilegeEscalation"] = false
	capabilities := object{"drop": []string{"ALL"}}
	if u, ok := s["runAsUser"].(int); (!ok || u == 0) && container["name"] != model.WaitName {
		capabilities["add"] = needed
	}
	s["capabilities"] = capabilities
}
