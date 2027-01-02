package platform

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

func onProfile(kind api.StorageProfileType) model.Config {
	return model.Config{Interfaces: []api.Interface{{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}}},
		StorageProfiles: &[]api.StorageProfile{{Uuid: model.Ptr("p"), Name: "nas", Type: kind}},
		Containers: &[]api.Container{{Name: "gonzo", Image: "x:1", Interface: "apps", Address: "192.168.50.10", Volumes: &[]string{"/config"},
			Disks: &[]api.ContainerDisk{{Uuid: model.Ptr("d"), Path: "/downloads", Profile: "nas"}}}}}
}

func TestContainersWithDisksOnANas(t *testing.T) {
	ready := func(generation int64) stored { return stored{"d": {ID: "d", Ready: true, Generation: generation}} }
	show := func(c model.Config, s stored) string {
		b, _ := json.Marshal(workloads(c, nil, s, nil))
		return string(b)
	}
	c := onProfile(api.StorageProfileTypeNfs)
	text := show(c, ready(1))
	for _, want := range []string{`"path":"/var/lib/kvguard-storage/disks/p/d"`, `"path":"/var/lib/kvguard-volumes/gonzo/config"`, `"hostUsers":true`, `"kvguard.local/host-users":"true"`, `"drop":["ALL"]`, `"allowPrivilegeEscalation":false`, `"replicas":1`} {
		if !strings.Contains(text, want) {
			t.Errorf("no %s in %s", want, text)
		}
	}
	if show(c, ready(1)) != text {
		t.Error("the same disk replaces the container each time")
	}
	// What runs has the mount of before, which does not come back.
	if show(c, ready(2)) == text {
		t.Error("a disk that was mounted again does not replace the container")
	}
	for _, s := range []stored{nil, {"d": {ID: "d"}}} {
		if away := show(c, s); away != "null" {
			t.Errorf("it starts without its disk: %s", away)
		}
	}
	if text := show(onProfile(api.StorageProfileTypeIscsi), ready(1)); !strings.Contains(text, `"hostUsers":false`) || strings.Contains(text, hostUsersLabel) {
		t.Errorf("a disk on iSCSI takes away the users of the container: %s", text)
	}
}

func TestDisksStayWhileTheirServiceStartsAgain(t *testing.T) {
	c := onProfile(api.StorageProfileTypeNfs)
	now := []storage.State{{ID: "p", State: api.ModuleStateRunning, Disks: []storage.DiskState{{ID: "d", Ready: true, Generation: 1}}}}
	m := &Manager{Stored: func(context.Context) ([]storage.State, error) { return now, nil }}
	m.readStored(t.Context(), c)
	now = []storage.State{{ID: "p", State: api.ModuleStateStarting}}
	m.readStored(t.Context(), c)
	if !m.stored["d"].Ready {
		t.Error("the disk is gone while the service starts again")
	}
	now = []storage.State{{ID: "p", State: api.ModuleStateFault, Message: "nas does not answer", Disks: []storage.DiskState{{ID: "d"}}}}
	m.readStored(t.Context(), c)
	if w := m.stored.waiting(model.StoredDisks(c)); !strings.Contains(w, "nas does not answer") {
		t.Errorf("it says %q", w)
	}
}
