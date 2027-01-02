package catalog

import (
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func TestVolumesOnStorageProfiles(t *testing.T) {
	a := App{Title: "Gonzo", Storage: []Storage{{Folder: "/downloads", Title: "Downloads"}}, Parts: []Part{{Volumes: []string{"/config", "/downloads"}}, {Name: "db", Companion: true, Volumes: []string{"/data"}}}}
	l := a.volumes()
	if len(l) != 3 || l[0].Path != "/downloads" || !l[0].Bulk || l[1].Path != "/config" || l[1].Bulk || model.Str(l[2].Part) != "db" {
		t.Errorf("volumes %+v", l)
	}
	c := model.Config{StorageProfiles: &[]api.StorageProfile{{Name: "nas"}}}
	disk := func(part, path, profile string) api.InstallRequest {
		return api.InstallRequest{Disks: &[]api.InstallDisk{{Part: &part, Path: path, Profile: profile}}}
	}
	for _, v := range []struct {
		r  api.InstallRequest
		ok bool
	}{{disk("", "/downloads", "nas"), true}, {disk("db", "/data", "nas"), true}, {disk("", "/data", "nas"), false}, {disk("", "/downloads", "none"), false}} {
		if err := checkDisks(c, a, v.r); (err == nil) != v.ok {
			t.Errorf("%+v: %v", *v.r.Disks, err)
		}
	}
	local, disks := onProfiles(a.Parts[0], disk("", "/downloads", "nas"))
	if len(local) != 1 || local[0] != "/config" || disks == nil || (*disks)[0].Path != "/downloads" || (*disks)[0].Profile != "nas" {
		t.Errorf("%v stay here, and %+v do not", local, disks)
	}
}
