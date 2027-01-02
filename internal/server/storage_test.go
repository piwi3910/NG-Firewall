package server

import (
	"context"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

type fakeStorage struct {
	states  []storage.State
	deleted []string
}

func (f *fakeStorage) States(context.Context) ([]storage.State, error) { return f.states, nil }
func (f *fakeStorage) Delete(_ context.Context, profile, disk string) error {
	f.deleted = append(f.deleted, profile+" "+disk)
	return nil
}

func TestDisksOnANAS(t *testing.T) {
	s, net, _, admin := ready(t)
	f := &fakeStorage{}
	s.Storage = f
	net.change(admin, 200, func(c map[string]any) {
		c["users"] = append(c["users"].([]any), map[string]any{"name": "op", "role": "operator", "password": pw})
		c["storageProfiles"] = []any{map[string]any{"name": "nas", "type": "smb", "server": "192.168.1.20", "share": "media", "username": "u", "password": "only for the nas"}}
		c["interfaces"] = append(c["interfaces"].([]any), map[string]any{"name": "br-apps", "type": "bridge", "mode": "static", "addresses": []any{"192.168.50.1/24"}, "members": []any{}})
		c["containers"] = []any{map[string]any{"name": "gonzo", "image": "docker.io/library/x:1", "interface": "br-apps", "address": "auto", "disks": []any{map[string]any{"path": "/downloads", "profile": "nas"}}}}
	})
	if d := jsonOf(t, net.do("GET", "/config/draft", admin, "", 200)); strings.Contains(d, "only for") {
		t.Error("the answer shows the password")
	}
	c := s.engine.DraftConfig()
	profile, disk := model.StorageID(model.StorageProfiles(c)[0]), model.StoredDisks(c)[0].ID
	f.states = []storage.State{{ID: profile, State: "running", Disks: []storage.DiskState{{ID: disk, Workload: "gonzo", Path: "/downloads", Ready: true}, {ID: "old", Workload: "before", Path: "/data"}}}}
	net.commit(admin, 200)

	a, err := s.GetStorage(t.Context(), api.GetStorageRequestObject{})
	got, _ := a.(api.GetStorage200JSONResponse)
	if err != nil || len(got) != 1 || len(got[0].Disks) != 2 {
		t.Fatalf("%v %+v", err, a)
	}
	if b, g := got[0].Disks[0], got[0].Disks[1]; b.InUse || !g.InUse {
		t.Errorf("the wrong disk is in use: %+v", got)
	}

	// What is in use stays, and only an administrator deletes the rest.
	op := net.signIn("op", pw, "", 200)
	at := "/status/storage/nas/disks/"
	net.do("DELETE", at+"old", op, "", 403)
	net.do("DELETE", at+disk, admin, "", 409)
	net.do("DELETE", "/status/storage/none/disks/old", admin, "", 404)
	if len(f.deleted) != 0 {
		t.Fatalf("deleted %v", f.deleted)
	}
	net.do("DELETE", at+"old", admin, "", 204)
	if len(f.deleted) != 1 || f.deleted[0] != profile+" old" {
		t.Errorf("deleted %v", f.deleted)
	}

	// The stored password does not go to another server.
	test := `{"name":"nas","type":"smb","server":"198.51.100.9","share":"media","username":"u","password":"` + model.SecretMask + `"}`
	net.do("POST", "/storage-profiles/test", op, test, 403)
	net.do("POST", "/storage-profiles/test", admin, test, 422)
}
