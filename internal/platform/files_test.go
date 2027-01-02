package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

// What the files for Docker Compose and Kubernetes can say. Such an object ran in K3s.
func imported() model.Config {
	yes := model.Ptr(true)
	return model.Config{Interfaces: []api.Interface{{Name: "apps", Type: api.InterfaceTypeBridge, Addresses: &[]string{"192.168.50.1/24"}}}, Containers: &[]api.Container{{
		Name: "web", Image: "x:1", Interface: "apps", Address: "192.168.50.10", Group: model.Ptr(33), ReadOnly: yes, WorkingDirectory: model.Ptr("/app"), Command: &[]string{"sh", "-c", "echo $(date)"},
		Files:             &[]api.ContainerFile{{Path: "/etc/web.conf", Text: "a"}, {Path: "/start", Text: "#!/bin/sh\n"}},
		Hosts:             &[]api.ContainerHost{{Name: "db", Address: "192.168.50.11"}, {Name: "database", Address: "192.168.50.11"}},
		SharedDirectories: &[]api.ContainerShare{{Path: "/data", Name: "data"}, {Path: "/up", Name: "data", Directory: model.Ptr("up"), ReadOnly: yes}},
		Companions:        &[]api.ContainerCompanion{{Name: "first", Image: "y:1", Once: yes, User: model.Ptr(os.Getuid()), Group: model.Ptr(os.Getgid()), Volumes: &[]string{"/own"}, SharedDirectories: &[]api.ContainerShare{{Path: "/d", Name: "data"}}}},
	}}}
}

func TestImportedPod(t *testing.T) {
	c := imported()
	b, err := json.Marshal(workloads(c, nil, nil, newDevices().stamp))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"command":["sh","-c","echo $$(date)"]`, `"workingDir":"/app"`, `"runAsGroup":33`, `"readOnlyRootFilesystem":true`, `{"hostnames":["db","database"],"ip":"192.168.50.11"}`,
		`"subPath":"up"`, `"mountPath":"/etc/web.conf"`, `"path":"/var/lib/kvguard-volumes/web/shared:data"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	if strings.Count(string(b), "shared:data") != 1 {
		t.Error("the shared directory is more than one volume")
	}
	if strings.Contains(string(b), `"restartPolicy":"Always"`) {
		t.Error("what runs once starts again")
	}
	(*(*c.Containers)[0].Files)[0].Text = "b"
	if next, _ := json.Marshal(workloads(c, nil, nil, newDevices().stamp)); string(next) == string(b) {
		t.Error("another file does not replace the pod")
	}
}

func TestFilesOfContainers(t *testing.T) {
	files, volumes, c := filepath.Join(t.TempDir(), "files"), t.TempDir(), imported()
	for range 2 {
		if err := makeFiles(files, volumes, c); err != nil {
			t.Fatal(err)
		}
	}
	mode := func(at string) os.FileMode {
		t.Helper()
		i, err := os.Stat(at)
		if err != nil {
			t.Fatal(err)
		}
		return i.Mode().Perm()
	}
	l := *(*c.Containers)[0].Files
	conf, start := filepath.Join(files, "web", fileName(l[0])), filepath.Join(files, "web", fileName(l[1]))
	if mode(files) != 0o700 || mode(conf) != 0o444 || mode(start) != 0o555 {
		t.Errorf("%o %o %o", mode(files), mode(conf), mode(start))
	}
	if a, b := mode(filepath.Join(volumes, "web/shared:data")), mode(filepath.Join(volumes, "web/companion:first/own")); a != 0o777 || b != 0o755 {
		t.Errorf("%o %o", a, b)
	}
	l[0].Text = "b"
	dropFiles(files, c)
	if _, err := os.Stat(conf); err == nil {
		t.Error("the old file is still there")
	}
	mode(start)
	dropFiles(files, model.Config{})
	if l, _ := os.ReadDir(files); len(l) != 0 {
		t.Errorf("%v", l)
	}
}
