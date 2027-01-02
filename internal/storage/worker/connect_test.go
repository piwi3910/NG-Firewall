package worker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/storage"
)

// tree writes files as the kernel has them below /sys.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	sys := t.TempDir()
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(sys, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sys, name), []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return sys
}

func TestTheDiskOfAnISCSITarget(t *testing.T) {
	sys := tree(t, map[string]string{
		"class/iscsi_session/session1/targetname":                                "iqn.2005-10.org:other",
		"class/iscsi_session/session1/device/target2:0:0/2:0:0:0/block/sdb/size": "1",
		"class/iscsi_session/session2/targetname":                                "iqn.2005-10.org:apps",
		"class/iscsi_session/session2/state":                                     "LOGGED_IN",
		"class/iscsi_session/session2/device/target3:0:0/3:0:0:1/block/sdc/size": "1",
	})
	for _, x := range []struct {
		target  string
		lun     int
		name    string
		session bool
	}{{"iqn.2005-10.org:apps", 1, "sdc", true}, {"iqn.2005-10.org:apps", 0, "", true}, {"iqn.2005-10.org:app", 0, "", false}} {
		if name, session := iscsiDiskIn(sys, x.target, x.lun); name != x.name || session != x.session {
			t.Errorf("%s %d gives %q %v", x.target, x.lun, name, session)
		}
	}
	if !linkedIn(sys, api.StorageProfileTypeIscsi, "iqn.2005-10.org:apps") || linkedIn(sys, api.StorageProfileTypeIscsi, "iqn.2005-10.org:other") {
		t.Error("only a session that is logged in counts")
	}
}

func TestTheDiskOfAnNVMeSubsystem(t *testing.T) {
	sys := tree(t, map[string]string{
		"class/nvme/nvme0/subsysnqn":                        "nqn.2014-08.local:own",
		"class/nvme/nvme0/nvme0n1/nsid":                     "1",
		"class/nvme/nvme1/subsysnqn":                        "nqn.2011-06.com:apps",
		"class/nvme/nvme1/state":                            "connecting",
		"class/nvme-subsystem/nvme-subsys1/subsysnqn":       "nqn.2011-06.com:apps",
		"class/nvme-subsystem/nvme-subsys1/nvme1n2/nsid":    "2",
		"class/nvme-subsystem/nvme-subsys1/nvme1c1n1/nsid":  "1",
		"class/nvme-subsystem/nvme-subsys1/nvme1/subsysnqn": "nqn.2011-06.com:apps",
	})
	if name, session := nvmeDiskIn(sys, "nqn.2011-06.com:apps", 2); name != "nvme1n2" || !session {
		t.Errorf("%q %v", name, session)
	}
	// A path of a multipath disk is not the disk.
	if name, _ := nvmeDiskIn(sys, "nqn.2011-06.com:apps", 1); name != "" {
		t.Errorf("%q is only one path", name)
	}
	if linkedIn(sys, api.StorageProfileTypeNvmeTcp, "nqn.2011-06.com:apps") {
		t.Error("it is not connected")
	}
}

func TestDisksAreFoundAgain(t *testing.T) {
	l := index{"a": {Profile: "p", Workload: "gonzo", Path: "/downloads"}, "b": {Profile: "other", Workload: "wiki", Path: "/data"}}
	nobody := func(string) bool { return false }
	for _, x := range []struct {
		disk storage.Disk
		used func(string) bool
		want string
	}{
		{storage.Disk{ID: "a", Workload: "renamed", Path: "/downloads"}, nobody, "a"},
		{storage.Disk{ID: "new", Workload: "gonzo", Path: "/downloads"}, nobody, "a"},
		{storage.Disk{ID: "new", Workload: "gonzo", Path: "/downloads"}, func(id string) bool { return id == "a" }, ""},
		{storage.Disk{ID: "new", Workload: "gonzo", Path: "/downloads", Part: "db"}, nobody, ""},
		// Another firewall uses the same folder.
		{storage.Disk{ID: "b", Workload: "wiki", Path: "/data"}, nobody, ""},
	} {
		if id, ok := l.find(x.disk, "p", x.used); id != x.want || ok != (x.want != "") {
			t.Errorf("%+v finds %q", x.disk, id)
		}
	}
}

func TestANewPasswordConnectsAgain(t *testing.T) {
	p := func(kind api.StorageProfileType, password string) string {
		server, user := "192.0.2.5", "u"
		return connection(api.StorageProfile{Type: kind, Server: &server, Username: &user, Password: &password})
	}
	for _, kind := range []api.StorageProfileType{api.StorageProfileTypeSmb, api.StorageProfileTypeIscsi} {
		if p(kind, "one") != p(kind, "one") || p(kind, "one") == p(kind, "two") || p(kind, "") == p(kind, "one") {
			t.Errorf("%s does not tell passwords apart", kind)
		}
	}
}
