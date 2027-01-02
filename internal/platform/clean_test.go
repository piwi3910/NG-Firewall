package platform

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/azrtydxb/Kuvryn-Guard/internal/api"
	"github.com/azrtydxb/Kuvryn-Guard/internal/engine"
	"github.com/azrtydxb/Kuvryn-Guard/internal/machines"
	"github.com/azrtydxb/Kuvryn-Guard/internal/model"
)

func put(t *testing.T, path string, size int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
}

func there(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func TestOrphanedParts(t *testing.T) {
	dir := t.TempDir()
	vm := api.VirtualMachine{Name: "unifi-os", Disks: &[]api.VirtualDisk{{Name: "data", SizeGb: 1}}, Installer: model.Ptr("https://example.com/new.iso")}
	c := model.Config{VirtualMachines: &[]api.VirtualMachine{vm}, Containers: &[]api.Container{{Name: "wiki", Volumes: &[]string{"/data/db"}, Companions: &[]api.ContainerCompanion{{Name: "db"}}}}}
	for _, d := range []string{"disk", "data", "old", machines.Installer(vm), model.InstallerDisk + "-00000000"} {
		put(t, filepath.Join(machines.Dir(dir, "unifi-os", d), machines.File), 1<<30)
	}
	for _, d := range []string{"data_db", "companion:db", "companion:cache"} {
		put(t, filepath.Join(dir, "wiki", d, "x"), 4096)
	}
	put(t, filepath.Join(dir, "home-assistant-os", "disk:disk", machines.File), 1<<30)
	oldInstallers(dir, c)
	all, err := Data(dir, c)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, x := range all {
		if !x.InUse {
			left = append(left, x.Name+"/"+model.Str(x.Part))
		}
		if x.Machine && (x.UsedBytes == 0 || x.UsedBytes >= x.Bytes) {
			t.Errorf("a sparse disk uses %d of %d", x.UsedBytes, x.Bytes)
		}
	}
	if want := []string{"home-assistant-os/", "unifi-os/disk:old", "wiki/companion:cache"}; !reflect.DeepEqual(left, want) {
		t.Errorf("%v, want %v", left, want)
	}
	if err := DeleteData(dir, "unifi-os", "disk:old"); err != nil || there(machines.Dir(dir, "unifi-os", "old")) || !there(machines.Dir(dir, "unifi-os", "data")) {
		t.Error("not only the old disk went", err)
	}
}

func TestErase(t *testing.T) {
	dir := t.TempDir()
	m := New(false)
	var said []string
	m.Log = func(kind, name, text string) { said = append(said, kind+" "+name+": "+text) }
	m.Running(model.Config{Containers: &[]api.Container{{Name: "used"}}})
	for _, n := range []string{"used", "gone", "other"} {
		put(t, filepath.Join(dir, n, "data", "x"), 4096)
	}
	m.erase(dir, []engine.Gone{{Name: "used"}, {Name: "gone"}, {Name: "never"}})
	m.deleting.Wait()
	if !there(filepath.Join(dir, "used", "data", "x")) || !there(filepath.Join(dir, "other")) || there(filepath.Join(dir, "gone")) {
		t.Error("the wrong data went")
	}
	if len(said) != 1 || !strings.HasPrefix(said[0], "cleanup-data gone: ") || !strings.HasSuffix(said[0], "freed 5 kB") {
		t.Errorf("the log says %q", said)
	}
	// Its pod writes once more while it ends.
	put(t, filepath.Join(dir, "gone", "data", "x"), 4096)
	m.sweep(dir, func(string) bool { return false })
	if !there(filepath.Join(dir, "gone")) {
		t.Error("it did not wait for the pod")
	}
	m.sweep(dir, func(string) bool { return true })
	if there(filepath.Join(dir, "gone")) {
		t.Error("what the pod wrote stays")
	}
	// A new one with this name is left alone.
	put(t, filepath.Join(dir, "gone", "data", "x"), 4096)
	m.sweep(dir, func(string) bool { return true })
	if !there(filepath.Join(dir, "gone")) {
		t.Error("the data of a new one went")
	}
	// So is what a backup brings back before the pod has ended.
	m.erase(dir, []engine.Gone{{Name: "other"}})
	m.deleting.Wait()
	m.returns("other")
	put(t, filepath.Join(dir, "other", "data", "x"), 4096)
	m.sweep(dir, func(string) bool { return true })
	if !there(filepath.Join(dir, "other")) {
		t.Error("restored data went")
	}
}

func TestUnusedImages(t *testing.T) {
	all := imagesOf(`REF TYPE DIGEST SIZE PLATFORMS LABELS
docker.io/library/nginx:1.29 application/vnd.oci.image.index.v1+json sha256:aa 60.1 MiB linux/amd64 io.cri-containerd.image=managed
docker.io/library/nginx@sha256:aa application/vnd.oci.image.index.v1+json sha256:aa 60.1 MiB linux/amd64 io.cri-containerd.image=managed
sha256:01 application/vnd.oci.image.index.v1+json sha256:aa 60.1 MiB linux/amd64 io.cri-containerd.image=managed
docker.io/grafana/grafana@sha256:bb application/vnd.oci.image.index.v1+json sha256:bb 200 MiB linux/amd64 -
quay.io/kubevirt/virt-api@sha256:cc application/vnd.oci.image.index.v1+json sha256:cc 90 MiB linux/amd64 -
ngfw.local/pause:2 application/vnd.oci.image.index.v1+json sha256:dd 1 MiB linux/amd64 -
ngfw.local/ips:1 application/vnd.oci.image.index.v1+json sha256:ee 1 MiB linux/amd64 -
`)
	names, waits := unused(all, []string{"nginx:1.29", "ngfw.local/pause:2"}, []string{"quay.io/kubevirt/virt-api@sha256:cc"})
	slices.Sort(names)
	if want := []string{"docker.io/grafana/grafana@sha256:bb", "ngfw.local/ips:1"}; !reflect.DeepEqual(names, want) || !waits {
		t.Errorf("%v %v", names, waits)
	}
	if names, waits := unused(all, []string{"docker.io/grafana/grafana:12@sha256:bb"}, nil); slices.Contains(names, "docker.io/grafana/grafana@sha256:bb") || !slices.Contains(names, "sha256:01") || waits {
		t.Errorf("%v %v", names, waits)
	}
	for in, want := range map[string]string{
		"nginx": "docker.io/library/nginx:latest", "docker.io/nginx:1": "docker.io/library/nginx:1", "a/b:2": "docker.io/a/b:2",
		"ghcr.io/a/b": "ghcr.io/a/b:latest", "localhost:5000/a": "localhost:5000/a:latest", "ngfw.local/pause:2": "ngfw.local/pause:2",
	} {
		if got := fullName(in); got != want {
			t.Errorf("%s is %s, want %s", in, got, want)
		}
	}
}

// Also of a firewall that deleted its last machine before there was a cleanup.
func TestDropStore(t *testing.T) {
	dir := t.TempDir()
	store, pure := filepath.Join(dir, "containerd"), filepath.Join(dir, "no-downloads")
	put(t, filepath.Join(store, "blob"), 8192)
	put(t, filepath.Join(store+trash, "half"), 4096)
	if n, err := dropStore(store, pure); err != nil || n != 4096 || there(store) || there(store+trash) || !there(pure) {
		t.Errorf("%d, %v", n, err)
	}
	if n, err := dropStore(store, pure); err != nil || n != 0 {
		t.Errorf("with nothing there: %d, %v", n, err)
	}
	if _, err := dropStore(filepath.Join(dir, "never", "containerd"), filepath.Join(dir, "never", "no-downloads")); err != nil {
		t.Error(err)
	}
}
