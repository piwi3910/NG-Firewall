package render

import (
	"encoding/json"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/objects"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

const (
	StorageUnit = "kvguard-storage.service"
	// StorageFile has the storage profiles, with their passwords.
	StorageFile = GeneratedDir + "/storage.json"
)

func init() { features = append(features, storageProfiles) }

// StorageSettings are the storage profiles of c with their disks.
func StorageSettings(c model.Config) storage.Settings {
	out := storage.Settings{Profiles: []storage.Profile{}}
	all := model.StoredDisks(c)
	for _, p := range model.StorageProfiles(c) {
		x := storage.Profile{ID: model.StorageID(p), Settings: p, Disks: []storage.Disk{}}
		for _, d := range all {
			if d.Profile == p.Name {
				x.Disks = append(x.Disks, storage.Disk{ID: d.ID, Workload: d.Workload, Path: d.Path, Part: d.Part, Folder: d.Folder, SizeGb: d.SizeGb, Machine: d.Machine, Off: d.Off})
			}
		}
		out.Profiles = append(out.Profiles, x)
	}
	return out
}

// storageProfiles runs the service that connects disks on a NAS, while there is a profile.
func storageProfiles(r *Rendered, c model.Config, _ objects.Contents) {
	if len(model.StorageProfiles(c)) == 0 {
		return
	}
	b, _ := json.MarshalIndent(StorageSettings(c), "", "  ")
	r.Files[StorageFile] = File{Content: string(b) + "\n", Mode: 0o600}
	r.Units = append(r.Units, Unit{Name: StorageUnit, Files: []string{StorageFile}, Reload: true, Optional: true})
}

// UsesTrueNAS reports whether a disk of c is a volume of TrueNAS.
func UsesTrueNAS(c model.Config) bool {
	for _, d := range model.StoredDisks(c) {
		if p, ok := model.StorageProfile(c, d.Profile); ok && p.Type == api.StorageProfileTypeTruenas {
			return true
		}
	}
	return false
}
